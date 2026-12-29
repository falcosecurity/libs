// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Copyright (C) 2023 The Falco Authors.
 *
 * This file is dual licensed under either the MIT or GPL 2. See MIT.txt
 * or GPL2.txt for full copies of the license.
 */

#pragma once

#include <helpers/base/shared_size.h>
#include <helpers/base/push_data.h>
#include <helpers/extract/extract_from_kernel.h>
#include <helpers/base/stats.h>

/* Concept of auxamp (auxiliary map):
 *
 * For variable size events we cannot directly reserve space into the ringbuf,
 * we need to use a bpf map as a temporary buffer to save our events. So every cpu
 * can use this temporary space when it receives a variable size event.
 *
 * This temporary space is represented as an `auxiliary map struct`. In
 * addition to the raw space (`data`) where we will save our event, there
 * are 2 integers placeholders that help us to understand in which part of
 * the buffer we are writing.
 *
 * struct auxiliary_map
 * {
 *	  uint8_t data[AUXILIARY_MAP_SIZE]; // raw space to save our variable-size event.
 *	  uint64_t payload_pos;	         // position of the first empty byte in the `data` buf.
 *	  uint8_t lengths_pos;	         // position the first empty slot into the lengths array of the
 *event.
 * };
 *
 * To better understand the two indexes `payload_pos` and `lengths_pos`
 * please see the description of the event format in
 * `helpers/base/push_data.h`
 *
 * Please note: The auxiliary map can contain events of at most 64 KB,
 * but the `AUXILIARY_MAP_SIZE` is 128 KB. We have chosen this
 * size to make the verifier understand that there will always be
 * 64 KB free for a new event parameter. This allow us to easily
 * write data into the map without many extra checks.
 *
 * Look at the macro `SAFE_ACCESS(x)` defined in `helpers/base/push_data.h`.
 * If `payload_pos` is lower than `MAX_PARAM_SIZE` we use this index to write
 * new bytes, otherwise we use `payload_pos & MAX_PARAM_SIZE` as index. So
 * the index will be always lower than `MAX_PARAM_SIZE`!
 *
 * Please note that in this last case we are actually overwriting our event!
 * Using `payload_pos & MAX_PARAM_SIZE` as index means that we have already
 * written at least `MAX_PARAM_SIZE` so we are overwriting our data. This is
 * not an issue! If we have already written more than `MAX_PARAM_SIZE`, the
 * event size will be surely greather than 64 KB, so at the end of the collection
 * phase the entire event will be discarded!
 */

/////////////////////////////////
// GET AUXILIARY MAP
////////////////////////////////

/* Take this segment if it is free, or already ours.
 *
 * The claim has to be indivisible: the filler can be preempted between reading the owner and
 * writing it, and two tasks that both come out of that window holding the same segment write
 * over each other's event. cmpxchg is the whole point of this function.
 *
 * The non-atomic path is only selected on kernels without the 5.12 atomics, and there the
 * tracepoint holds preemption off around the probe, so a filler cannot be interrupted mid-claim
 * and the store cannot race. See g_bpf_atomics.
 */
static __always_inline bool auxmap__claim(struct auxiliary_map *auxmap, uint64_t me) {
	if(g_bpf_atomics) {
		const uint64_t prev = __sync_val_compare_and_swap(&auxmap->owner, 0, me);
		return prev == 0 || prev == me;
	}

	const uint64_t owner = READ_ONCE(auxmap->owner);
	if(owner != 0 && owner != me) {
		return false;
	}
	WRITE_ONCE(auxmap->owner, me);
	return true;
}

/* Claim a segment of this CPU's pool for this task. A segment this task already owns counts as
 * free, so one left claimed by a build that never reached submit is reused rather than stranded.
 *
 * @return the claimed segment, or NULL if none is free.
 */
static __always_inline struct auxiliary_map *auxmap__get(void) {
	const uint64_t me = bpf_get_current_pid_tgid();
	const uint32_t base = maps__auxiliary_map_base();

	/* Search by index, look up once afterwards: see auxmap__resume(). DEPTH means "none". */
	uint32_t slot = AUXMAP_POOL_DEPTH;

#pragma clang loop unroll(full)
	for(uint32_t i = 0; i < AUXMAP_POOL_DEPTH; i++) {
		if(slot != AUXMAP_POOL_DEPTH) {
			continue;
		}
		struct auxiliary_map *auxmap = maps__get_auxiliary_map_slot(base + i);
		if(!auxmap) {
			/* For the verifier only; the map is sized n_possible_cpus *
			 * AUXMAP_POOL_DEPTH. Break, not continue: a lookup only fails past
			 * max_entries. */
			break;
		}
		if(auxmap__claim(auxmap, me)) {
			slot = i;
		}
	}

	/* Every segment is in use, so drop this event. */
	if(slot == AUXMAP_POOL_DEPTH) {
		struct counter_map *counter = maps__get_counter_map();
		if(counter) {
			/* Attempted before dropped, and never one without the other: consumers divide
			 * n_drops by n_evts and require every drop to be in both. */
			counter->n_evts++;
			counter->n_drops_auxmap_pool_full++;
		}
		return NULL;
	}

	/* Cannot fail: slot came from a lookup that already succeeded. */
	return maps__get_auxiliary_map_slot(base + slot);
}

/* Release the claim. Until this runs, a build arriving on this CPU takes another segment.
 */
static __always_inline void auxmap__put(struct auxiliary_map *auxmap) {
	WRITE_ONCE(auxmap->owner, 0);
}

#ifdef BPF_ITERATOR_SUPPORT
static __always_inline struct auxiliary_map *auxmap_iter__get() {
	return maps__get_iter_auxiliary_map();
}
#endif /* BPF_ITERATOR_SUPPORT */

/////////////////////////////////
// STORE EVENT HEADER INTO THE AUXILIARY MAP
////////////////////////////////

/**
 * @brief Push the event header inside the auxiliary map.
 *
 * Please note: we call this method `preload` since we cannot completely fill the
 * event header. When we call this method we don't know yet the overall size of
 * the event, we discover it only at the end of the collection phase. We have
 * to use the `auxmap__finalize_event_header` to "finalize" the header, inserting
 * also the total event length.
 *
 * @param auxmap pointer to the auxmap in which we are writing our event header.
 * @param event_type This is the type of the event that we are writing into the map.
 */
static __always_inline void auxmap__preload_event_header(struct auxiliary_map *auxmap,
                                                         uint16_t event_type) {
	uint8_t nparams = maps__get_event_num_params(event_type);

	/*
	 * Avoid byte-by-byte stores from writing packed header fields directly.
	 * `struct ppm_evt_hdr` is packed, so field assignments can be lowered to
	 * byte stores. By building the header as a local value and copying it with
	 * __builtin_memcpy, clang can lower the copy into wider stores at naturally
	 * aligned destination offsets (ts/tid/len/type).
	 */
	struct ppm_evt_hdr hdr = {0};
	hdr.ts = maps__get_boot_time() + bpf_ktime_get_boot_ns();
	hdr.tid = bpf_get_current_pid_tgid() & 0xffffffff;
	hdr.type = event_type;
	hdr.nparams = nparams;
	__builtin_memcpy(&auxmap->data[0], &hdr, sizeof(struct ppm_evt_hdr));

	auxmap->payload_pos = sizeof(struct ppm_evt_hdr) + nparams * sizeof(uint16_t);
	auxmap->lengths_pos = sizeof(struct ppm_evt_hdr);
	auxmap->event_type = event_type;
}

/* Find a segment this task owns anywhere in the array, rather than in this CPU's pool.
 *
 * Inlined, even though it only runs for a build that changed CPU and a subprogram would be
 * walked once per program instead of once per resume site: every caller of auxmap__resume()
 * tail-calls, and a program that both tail-calls and calls a subprogram is rejected unless the
 * JIT compiled it. Nothing else in the probe pairs the two, and needing a working JIT to load at
 * all is the worse trade.
 *
 * @return the index into `auxiliary_maps`, or AUXMAP_POOL_NO_SLOT if this task owns nothing.
 */
static __always_inline uint32_t auxmap__find_owned_slot(const uint64_t me) {
	const uint32_t entries = g_auxmap_pool_entries;

	for(uint32_t i = 0; i < entries; i++) {
		struct auxiliary_map *auxmap = maps__get_auxiliary_map_slot(i);
		if(!auxmap) {
			/* For the verifier only: the bound is the array's own size. */
			break;
		}
		if(READ_ONCE(auxmap->owner) == me) {
			return i;
		}
	}
	return AUXMAP_POOL_NO_SLOT;
}

/* The segment this build already owns in this CPU's pool, claiming nothing.
 *
 * For code that runs in the middle of a build and cannot be handed the pointer -- a bpf_loop
 * callback, whose context cannot carry a map value pointer. Such code must not call
 * auxmap__get(): that claims, and "a segment this task already owns counts as free" only makes
 * it return the right one when the build happens to hold the first free slot.
 *
 * @return the segment, or NULL if this CPU's pool holds none of this task's.
 */
static __always_inline struct auxiliary_map *auxmap__owned(void) {
	const uint64_t me = bpf_get_current_pid_tgid();
	const uint32_t base = maps__auxiliary_map_base();

	/* An index out of the loop rather than a pointer: a map value pointer per iteration
	 * multiplies the verifier's work by the slot count, which recvmmsg_x cannot afford. */
	uint32_t slot = AUXMAP_POOL_DEPTH;

#pragma clang loop unroll(full)
	for(uint32_t i = 0; i < AUXMAP_POOL_DEPTH; i++) {
		if(slot != AUXMAP_POOL_DEPTH) {
			continue;
		}
		struct auxiliary_map *auxmap = maps__get_auxiliary_map_slot(base + i);
		if(auxmap && READ_ONCE(auxmap->owner) == me) {
			slot = i;
		}
	}

	if(slot == AUXMAP_POOL_DEPTH) {
		return NULL;
	}
	return maps__get_auxiliary_map_slot(base + slot);
}

/**
 * @brief Recover the segment this build was using, at the top of a tail-called continuation.
 * The BPF stack does not survive a tail call and ctx is read-only, so it is found by owner.
 *
 * @return the segment, or NULL if this build lost it: the caller must return without submitting.
 */
static __always_inline struct auxiliary_map *auxmap__resume(void) {
	struct auxiliary_map *auxmap = auxmap__owned();
	if(auxmap) {
		return auxmap;
	}

	/* Not in this CPU's pool, which does not mean the segment is gone: a preempted filler can
	 * also have been migrated -- a BPF program on a tracepoint is only pinned to its CPU from
	 * 7.0 -- and then this is the wrong pool to look in. */
	const uint32_t owned = auxmap__find_owned_slot(bpf_get_current_pid_tgid());
	if(owned != AUXMAP_POOL_NO_SLOT) {
		auxmap = maps__get_auxiliary_map_slot(owned);
		if(auxmap) {
			struct counter_map *counter = maps__get_counter_map();
			if(counter) {
				counter->n_auxmap_migrations++;
			}
			return auxmap;
		}
	}

	/* The build this was continuing is gone: another event claimed its segment while it was
	 * suspended. Counted as attempted here rather than at auxmap__submit_event(), which this
	 * build will never reach, and in both drop counters, the tail-call count being a subset of
	 * the total. */
	struct counter_map *counter = maps__get_counter_map();
	if(counter) {
		counter->n_evts++;
		counter->n_drops_auxmap_reentrancy++;
		counter->n_drops_auxmap_reentrancy_tail_call++;
	}
	return NULL;
}

#ifdef BPF_ITERATOR_SUPPORT

/**
 * @brief Push the iterator event header inside the auxiliary map.
 *
 * Please note: we call this method `preload` since we cannot completely fill the event header. When
 * we call this method we don't know yet the overall size of the event, we discover it only at the
 * end of the collection phase. We have to use the `auxmap__finalize_event_header` to "finalize" the
 * header, inserting also the total event length.
 *
 * @param auxmap pointer to the auxmap in which we are writing our iterator event header.
 * @param tgid_pid This is `tgid << 32 | pid`, where `tgid` and `pid` are the thread group id and
 * the thread id of the task the iterator event is related to.
 * @param event_type This is the type of the iterator event that we are writing into the map.
 */
static __always_inline void auxmap_iter__preload_event_header(struct auxiliary_map *auxmap,
                                                              uint64_t tgid_pid,
                                                              uint16_t event_type) {
	struct ppm_evt_hdr *hdr = (struct ppm_evt_hdr *)auxmap->data;
	uint8_t nparams = maps__get_event_num_params(event_type);
	hdr->ts = 0;  // The timestamp field is currently not used.
	hdr->tid = tgid_pid;
	hdr->type = event_type;
	hdr->nparams = nparams;
	auxmap->payload_pos = sizeof(struct ppm_evt_hdr) + nparams * sizeof(uint16_t);
	auxmap->lengths_pos = sizeof(struct ppm_evt_hdr);
	auxmap->event_type = event_type;
}

#endif /* BPF_ITERATOR_SUPPORT */

/**
 * @brief Finalize the event header writing the overall event len.
 *
 * @param auxmap pointer to the auxmap in which we are writing our event header.
 */
static __always_inline void auxmap__finalize_event_header(struct auxiliary_map *auxmap) {
	struct ppm_evt_hdr *hdr = (struct ppm_evt_hdr *)auxmap->data;
	hdr->len = auxmap->payload_pos;
}

#ifdef BPF_ITERATOR_SUPPORT

/**
 * @brief Finalize the iterator event header writing the overall event len.
 *
 * @param auxmap pointer to the auxmap in which we are writing our iterator event header.
 */
static __always_inline void auxmap_iter__finalize_event_header(struct auxiliary_map *auxmap) {
	auxmap__finalize_event_header(auxmap);
}

#endif /* BPF_ITERATOR_SUPPORT */

/////////////////////////////////
// COPY EVENT FROM AUXMAP TO RINGBUF/SEQ FILE
////////////////////////////////

/**
 * @brief Copy the entire event from the auxiliary map to bpf ringbuf.
 * If the event is correctly copied in the ringbuf we increment the number
 * of events sent to userspace, otherwise we increment the dropped events.
 *
 * @param auxmap pointer to the auxmap in which we have already written the entire event.
 */
static __always_inline void auxmap__submit_event(struct auxiliary_map *auxmap) {
	struct counter_map *counter = maps__get_counter_map();

	if(READ_ONCE(auxmap->owner) != bpf_get_current_pid_tgid()) {
		if(counter) {
			/* The n_evts++ below is unreachable now, so count the attempt here: this event
			 * was built, it just cannot be shipped. */
			counter->n_evts++;
			counter->n_drops_auxmap_reentrancy++;
		}
		return;
	}

	if(!counter) {
		auxmap__put(auxmap);
		return;
	}

	struct ringbuf_map *rb = maps__get_ringbuf_map();
	if(!rb) {
		/* This should never happen in tail-called exit programs because we check it in `sys_exit`
		 * dispatcher. It can happen in TOCTOU mitigation programs. */
		bpf_printk("FAILURE: unable to obtain the ring buffer");
		auxmap__put(auxmap);
		return;
	}

	/* This counts the event seen by the drivers even if they are dropped because the buffer is
	 * full. */
	counter->n_evts++;

	if(auxmap->payload_pos > MAX_EVENT_SIZE) {
		counter->n_drops_max_event_size++;
		auxmap__put(auxmap);
		return;
	}

	/* `BPF_RB_NO_WAKEUP` means that we don't send to userspace a notification
	 *  when a new event is in the buffer.
	 */
	int err = bpf_ringbuf_output(rb, auxmap->data, auxmap->payload_pos, BPF_RB_NO_WAKEUP);
	if(err) {
		counter->n_drops_buffer++;
		compute_event_types_stats(auxmap->event_type, counter);
	}
	auxmap__put(auxmap);
}

#ifdef BPF_ITERATOR_SUPPORT

/**
 * @brief Copy the entire event from the auxiliary map to the seq file.
 * If the event is correctly copied in the seq file, it is accounted as sent; in case of
 * unrecoverable errors, it is accounted as dropped.
 *
 * @param auxmap pointer to the auxmap in which we have already written the entire event.
 * @param seq pointer to the sequential file the event must be written to.
 * @return one of the following values, that must directly be returned by the calling BPF iterator
 * program:
 * - `0` on success, or when the event exceeds the seq file's fixed backing buffer size: in the
 * latter case the event is dropped and no write is attempted, so no overflow flag is set and the
 * kernel advances to the next object without error.
 * - `1` when `bpf_seq_write()` fails because the backing buffer had prior data that did not leave
 * enough room: the kernel interprets this as "retry the same object", flushing the existing data to
 * userspace; on the subsequent run the object is re-presented to the BPF program with an empty
 * buffer, so the event may still be delivered.
 */
static __always_inline int auxmap_iter__submit_event(struct auxiliary_map *auxmap,
                                                     struct seq_file *seq) {
	struct iter_counters *counters = maps__get_iter_counters();
	if(!counters) {
		return 0;
	}

	if(auxmap->payload_pos > MAX_ITER_EVENT_SIZE) {
		counters->n_drops_max_event_size++;
		return 0;
	}

	const uint16_t evt_type = auxmap->event_type;
	const size_t seq_count = seq->count;
	const size_t seq_size = seq->size;

	/* If the buffer is currently empty and the event still exceeds the full backing buffer size,
	 * no amount of flushing will ever allow it to fit. In this case we must NOT call
	 * `bpf_seq_write()`: doing so would set the seq overflow flag, causing the kernel to return
	 * `-E2BIG` to userspace without advancing `seq->index`, which results in the same oversized
	 * event being retried on every subsequent `read()` indefinitely. Instead, drop the event here
	 * and return 0 with no write: the kernel sees a clean return, advances normally to the next
	 * object, and no error is surfaced to userspace. */
	if(seq_count == 0 && auxmap->payload_pos >= seq_size) {
		account_iter_event_drop(evt_type, counters);
		return 0;
	}

	/* After the guard above, `bpf_seq_write()` can only fail when the buffer already contains data
	 * from previous objects (`seq_count > 0`) and the remaining space is insufficient.
	 * Return 1 so the kernel flushes the buffer and re-presents the current object. */
	if(bpf_seq_write(seq, auxmap->data, auxmap->payload_pos) < 0) {
		return 1;
	}

	account_iter_event_processed(evt_type, counters);
	return 0;
}

#endif /* BPF_ITERATOR_SUPPORT */

/////////////////////////////////
// STORE EVENT PARAMS INTO THE AUXILIARY MAP
////////////////////////////////

/* All these `auxmap__store_(x)_param` helpers have the task
 * to store a particular param inside the bpf auxiliary map.
 * Note: `push__` functions store only some bytes into the map
 * and increment the payload pos. To store an entire param
 * we could need one or more `push__` helpers and one final `push__param_len`
 * to save the overall param len into the `lengths_array` seen into
 * `helpers/base/push_data.h` file.
 */

/* Kfuncs used to mark RCU critical sections. For sleepable programs, their usage is required to
 * avoid the verifier marking pointers as untrusted.
 */
extern void bpf_rcu_read_lock(void) __ksym __weak;
extern void bpf_rcu_read_unlock(void) __ksym __weak;

/**
 * @brief This function must be used when we are not able to correctly
 * collect the param. We simply put the param length to 0 into the
 * `lengths_array` of the event, so the userspace can easely understand
 * that the param is empty.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 */
static __always_inline void auxmap__store_empty_param(struct auxiliary_map *auxmap) {
	push__param_len(auxmap->data, &auxmap->lengths_pos, 0);
}

/**
 * @brief This helper should be used to store signed 32 bit params.
 * The following types are compatible with this helper:
 * - PT_INT32
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param param param to store
 */
static __always_inline void auxmap__store_s32_param(struct auxiliary_map *auxmap, int32_t param) {
	push__s32(auxmap->data, &auxmap->payload_pos, param);
	push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(int32_t));
}

/**
 * @brief This helper should be used to store signed 64 bit params.
 * The following types are compatible with this helper:
 * - PT_INT64
 * - PT_ERRNO
 * - PT_PID
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param param param to store
 */
static __always_inline void auxmap__store_s64_param(struct auxiliary_map *auxmap, int64_t param) {
	push__s64(auxmap->data, &auxmap->payload_pos, param);
	push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(int64_t));
}

/**
 * @brief This helper should be used to store unsigned 8 bit params.
 * The following types are compatible with this helper:
 * - PT_UINT8
 * - PT_SIGTYPE
 * - PT_FLAGS8
 * - PT_ENUMFLAGS8
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param param param to store
 */
static __always_inline void auxmap__store_u8_param(struct auxiliary_map *auxmap, uint8_t param) {
	push__u8(auxmap->data, &auxmap->payload_pos, param);
	push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(uint8_t));
}

/**
 * @brief This helper should be used to store unsigned 16 bit params.
 * The following types are compatible with this helper:
 * - PT_UINT16
 * - PT_PORT
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param param param to store
 */
static __always_inline void auxmap__store_u16_param(struct auxiliary_map *auxmap, uint16_t param) {
	push__u16(auxmap->data, &auxmap->payload_pos, param);
	push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(uint16_t));
}

/**
 * @brief This helper should be used to store unsigned 32 bit params.
 * The following types are compatible with this helper:
 * - PT_UINT32
 * - PT_UID
 * - PT_GID
 * - PT_SIGSET
 * - PT_MODE
 * - PT_FLAGS32
 * - PT_ENUMFLAGS32
 * - PT_IPV4ADDR
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param param param to store
 */
static __always_inline void auxmap__store_u32_param(struct auxiliary_map *auxmap, uint32_t param) {
	push__u32(auxmap->data, &auxmap->payload_pos, param);
	push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(uint32_t));
}

/**
 * @brief This helper should be used to store unsigned 64 bit params.
 * The following types are compatible with this helper:
 * - PT_UINT64
 * - PT_RELTIME
 * - PT_ABSTIME
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param param param to store
 */
static __always_inline void auxmap__store_u64_param(struct auxiliary_map *auxmap, uint64_t param) {
	push__u64(auxmap->data, &auxmap->payload_pos, param);
	push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(uint64_t));
}

/**
 * @brief This helper should be used to store IPv6 address params.
 * The following types are compatible with this helper:
 * - PT_IPV6ADDR
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param addr IPv6 address to store
 */
static __always_inline void auxmap__store_ipv6_addr_param(struct auxiliary_map *auxmap,
                                                          uint32_t addr[4]) {
	push__ipv6(auxmap->data, &auxmap->payload_pos, addr);
	push__param_len(auxmap->data, &auxmap->lengths_pos, IPV6_SIZE);
}

/**
 * @brief This helper stores the charbuf pointed by `charbuf_pointer`
 * into the auxmap. We read until we find a `\0`, if the charbuf length
 * is greater than `len_to_read`, we read up to `len_to_read-1` bytes
 * and add the `\0`. For more details, look at the underlying
 * `push__charbuf` method
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param charbuf_pointer pointer to the charbuf to store.
 * @param len_to_read upper bound limit.
 * @param mem from which memory we need to read: user-space or kernel-space.
 * @return number of bytes read.
 */
static __always_inline uint16_t auxmap__store_charbuf_param(struct auxiliary_map *auxmap,
                                                            unsigned long charbuf_pointer,
                                                            uint16_t len_to_read,
                                                            enum read_memory mem) {
	uint16_t charbuf_len = 0;
	/* This check is just for performance reasons. Is useless to check
	 * `len_to_read > 0` here, since `len_to_read` is just the upper bound.
	 */
	if(charbuf_pointer) {
		charbuf_len = push__charbuf(auxmap->data,
		                            &auxmap->payload_pos,
		                            charbuf_pointer,
		                            len_to_read,
		                            mem);
	}
	/* If we are not able to push anything with `push__charbuf`
	 * `charbuf_len` will be equal to `0` so we will send an
	 * empty param to userspace.
	 */
	push__param_len(auxmap->data, &auxmap->lengths_pos, charbuf_len);
	return charbuf_len;
}

/**
 * @brief This helper stores the bytebuf pointed by `bytebuf_pointer`
 * into the auxmap. The bytebuf has a fixed len `len_to_read`. If we
 * are not able to read exactly `len_to_read` bytes we will push an
 * empty param in the map, so param_len=0.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param bytebuf_pointer pointer to the bytebuf to store.
 * @param len_to_read number of bytes to read.
 * @param mem from which memory we need to read: user-space or kernel-space.
 * @return number of bytes read.
 */
static __always_inline uint16_t auxmap__store_bytebuf_param(struct auxiliary_map *auxmap,
                                                            unsigned long bytebuf_pointer,
                                                            uint16_t len_to_read,
                                                            enum read_memory mem) {
	uint16_t bytebuf_len = 0;
	/* This check is just for performance reasons. */
	if(bytebuf_pointer && len_to_read > 0) {
		bytebuf_len = push__bytebuf(auxmap->data,
		                            &auxmap->payload_pos,
		                            bytebuf_pointer,
		                            len_to_read,
		                            mem);
	}
	/* If we are not able to push anything with `push__bytebuf`
	 * `bytebuf_len` will be equal to `0` so we will send an
	 * empty param to userspace.
	 */
	push__param_len(auxmap->data, &auxmap->lengths_pos, bytebuf_len);
	return bytebuf_len;
}

/**
 * NOTE: this helper relies on specific features and doesn't implement any fallback mechanism for
 * them. See `push__user_task_bytebuf()` for more information.
 *
 * @brief This helper stores the bytebuf pointed by `bytebuf_pointer` into the auxmap.
 * `bytebuf_pointer` must be a pointer in the user space memory of the provided task. The bytebuf
 * has a fixed len `len_to_read`. If we are not able to read exactly `len_to_read` bytes we will
 * push an empty param in the map, so param_len=0.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param bytebuf_pointer pointer to the bytebuf in the user space memory of `task`.
 * @param len_to_read bytes that we need to read from the pointer.
 * @param task task from which user space memory we need to read.
 * @return number of bytes read.
 */
static __always_inline uint16_t auxmap__store_user_task_bytebuf_param(struct auxiliary_map *auxmap,
                                                                      unsigned long bytebuf_pointer,
                                                                      uint16_t len_to_read,
                                                                      struct task_struct *task) {
	uint16_t bytebuf_len = 0;
	/* This check is just for performance reasons. */
	if(bytebuf_pointer && len_to_read > 0) {
		bytebuf_len = push__user_task_bytebuf(auxmap->data,
		                                      &auxmap->payload_pos,
		                                      bytebuf_pointer,
		                                      len_to_read,
		                                      task);
	}
	/* If we are not able to push anything with `push__user_task_bytebuf`. `bytebuf_len` will be
	 * equal to `0` so we will send an empty param to userspace.
	 */
	push__param_len(auxmap->data, &auxmap->lengths_pos, bytebuf_len);
	return bytebuf_len;
}

/**
 * @brief This helper stores a char buffer array as a byte buffer into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param start_pointer pointer where we start to read.
 * @param len_to_read len that we can ideally read.
 * @param max_len max len that we can read.
 */
static __always_inline void auxmap__store_charbufarray_as_bytebuf(struct auxiliary_map *auxmap,
                                                                  unsigned long start_pointer,
                                                                  uint16_t len_to_read,
                                                                  uint16_t max_len) {
	/* Here we read an array of charbufs starting from a pointer.
	 * We could also read the array element per element but
	 * since we know the total len we read it as a `bytebuf`.
	 * Since this is an array of charbufs the `\0` after every argument are preserved.
	 * We just need to add a final `\0` in case we args are too long and we have a partial
	 * read.
	 */
	if(len_to_read >= max_len) {
		len_to_read = max_len;
	}

	/* if `auxmap__store_bytebuf_param` returns 0 we will send an empty param.
	 * we don't need the final `\0`.
	 */
	if(auxmap__store_bytebuf_param(auxmap, start_pointer, len_to_read, USER) > 0) {
		// maybe we read only part of the last argument so we need to put a `\0` at the end.
		push__previous_character(auxmap->data, &auxmap->payload_pos, '\0');
	}
}

/**
 * NOTE: this helper relies on specific features and doesn't implement any fallback mechanism for
 * them. See `auxmap__store_user_task_bytebuf_param()` for more information.
 *
 * @brief This helper stores a char buffer array from the user memory of the provided task into the
 * auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param start_pointer pointer where we start to read.
 * @param len_to_read len that we can ideally read.
 * @param max_len max len that we can read.
 * @param task task from which user space memory we need to read.
 */
static __always_inline void auxmap__store_user_task_charbufarray_param(struct auxiliary_map *auxmap,
                                                                       unsigned long start_pointer,
                                                                       uint16_t len_to_read,
                                                                       uint16_t max_len,
                                                                       struct task_struct *task) {
	/* Here we read an array of charbufs starting from a pointer. We could also read the array
	 * element per element but since we know the total len we read it as a `bytebuf`. Since this is
	 * an array of charbufs, the `\0` after every argument are preserved. We just need to add a
	 * final `\0` in case data are too long and we have a partial read.
	 */
	if(len_to_read >= max_len) {
		len_to_read = max_len;
	}

	/* If `auxmap__store_user_task_bytebuf_param()` returns 0 we will send an empty param. We don't
	 * need the final `\0`.
	 */
	if(auxmap__store_user_task_bytebuf_param(auxmap, start_pointer, len_to_read, task) > 0) {
		/* Ensure there is a final `\0` at the end of the pushed data. */
		push__previous_character(auxmap->data, &auxmap->payload_pos, '\0');
	}
}

/**
 * @brief This helper stores the exe + args in just one helper
 * This is the unique helper that stores 2 different params (`exe` and `args`)
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param charbuf pointer array, obtained directly from the syscall (`argv`).
 */
static __always_inline void auxmap__store_exe_args_failure(struct auxiliary_map *auxmap,
                                                           char **array) {
	unsigned long charbuf_pointer = 0;
	uint16_t exe_len = 0;

	if(array == NULL) {
		/* We need to store both the exe and the args.
		 * To be compliant with other drivers we send an empty string as exe not a param with
		 * len==0.
		 */
		push__new_character(auxmap->data, &auxmap->payload_pos, '\0');
		push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(char));

		auxmap__store_empty_param(auxmap);
		return;
	}

	/* Here we read the pointer to `exe` and we store it */
	if(bpf_probe_read_user(&charbuf_pointer, sizeof(charbuf_pointer), &array[0])) {
		/* we cannot read the pointer so `exe` will be `0` */
		push__param_len(auxmap->data, &auxmap->lengths_pos, 0);
	} else {
		/* we push the `exe` as a separate arg. */
		exe_len = push__charbuf(auxmap->data,
		                        &auxmap->payload_pos,
		                        charbuf_pointer,
		                        MAX_PROC_EXE,
		                        USER);
		push__param_len(auxmap->data, &auxmap->lengths_pos, exe_len);
	}

	/* Here we read the pointers to `args` and we store it.
	 * `payload_pos` points after `exe`
	 */
	uint64_t initial_payload_pos = auxmap->payload_pos;
	uint16_t args_len = 0;
	/* Precompute the budget for args so the loop only tracks one variable,
	 * reducing verifier range-tracking complexity on kernel 7.0+.
	 */
	uint16_t args_space = (exe_len < MAX_PROC_ARG_ENV) ? (MAX_PROC_ARG_ENV - exe_len) : 0;
	/* No room left for args. Skip the loop to avoid advancing `payload_pos`
	 * without a matching length, which would desync subsequent params.
	 */
	if(args_space == 0) {
		push__param_len(auxmap->data, &auxmap->lengths_pos, 0);
		return;
	}
	/* Index 1 because we skip the `exe` */
	for(uint8_t index = 1; index < MAX_CHARBUF_POINTERS; ++index) {
		if(bpf_probe_read_user(&charbuf_pointer, sizeof(charbuf_pointer), &array[index])) {
			break;
		}

		if(!charbuf_pointer) {
			break;
		}

		args_len += push__charbuf(auxmap->data,
		                          &auxmap->payload_pos,
		                          charbuf_pointer,
		                          MAX_PROC_ARG_ENV,
		                          USER);

		/* the sum of `exe` + `args` should be `<= MAX_PROC_ARG_ENV` */
		if(args_len >= args_space) {
			args_len = args_space;
			break;
		}
	}

	if(args_len > 0) {
		auxmap->payload_pos = initial_payload_pos + args_len;
		push__previous_character(auxmap->data, &auxmap->payload_pos, '\0');
	}
	push__param_len(auxmap->data, &auxmap->lengths_pos, args_len);
}

/**
 * @brief Use `auxmap__store_env_failure` when you have to store
 * `argv` or `envp` params from an execve-family syscall.
 * You have to provide an index that states where to start
 * the charbuf collection. This is becuase with `argv` we want to avoid
 * the first param (`argv[0]`), since it is already collected with
 * `auxmap__store_execve_exe`.
 *
 * Please note: right now we assume that our arrays have no more
 * than `MAX_CHARBUF_POINTERS`
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param array charbuf pointer array, obtained directly from the syscall (`argv` or `envp`).
 */
static __always_inline void auxmap__store_env_failure(struct auxiliary_map *auxmap, char **array) {
	unsigned long charbuf_pointer = 0;
	uint16_t arg_len = 0;
	uint16_t total_len = 0;
	uint64_t initial_payload_pos = auxmap->payload_pos;

	if(array == NULL) {
		auxmap__store_empty_param(auxmap);
		return;
	}

	for(uint8_t index = 0; index < MAX_CHARBUF_POINTERS; ++index) {
		if(bpf_probe_read_user(&charbuf_pointer, sizeof(charbuf_pointer), &array[index])) {
			break;
		}

		if(!charbuf_pointer) {
			break;
		}

		arg_len = push__charbuf(auxmap->data,
		                        &auxmap->payload_pos,
		                        charbuf_pointer,
		                        MAX_PROC_ARG_ENV,
		                        USER);
		total_len += arg_len;

		/* the sum of all env variables lengths should be `<= MAX_PROC_ARG_ENV` */
		if(total_len >= MAX_PROC_ARG_ENV) {
			total_len = MAX_PROC_ARG_ENV;
			break;
		}
	}

	auxmap->payload_pos = initial_payload_pos + total_len;
	push__previous_character(auxmap->data, &auxmap->payload_pos, '\0');
	push__param_len(auxmap->data, &auxmap->lengths_pos, total_len);
}

/**
 * @brief Store sockaddr info taken from syscall parameters.
 * This helper doesn't have the concept of `outbound` and `inbound` connections
 * since we read from userspace sockaddr struct. We have no to extract
 * different data in the kernel according to the direction as in
 * `auxmap__store_socktuple_param`.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param sockaddr_pointer pointer to the sockaddr struct
 * @param addrlen overall length of the sockaddr struct
 */
static __always_inline void auxmap__store_sockaddr_param(struct auxiliary_map *auxmap,
                                                         unsigned long sockaddr_pointer,
                                                         uint16_t addrlen) {
	uint16_t final_param_len = 0;

	/* We put the struct sockaddr in our auxmap, since we have to write other
	 * data in the map, we push this temporary information in the second half
	 * of the map (so in the second 64 KB), that will never be used unless the
	 * event is invalid (too big).
	 *
	 *
	 * Please note: we don't increment `payload pos` since we use this counter
	 * only when we write correct data into our map. Here we use this space
	 * as scratch, we won't push these extra data to userspace!
	 *
	 * AUXMAP:
	 *
	 * 						 first half of the
	 * 						  auxmap ends here
	 * 						   (first 64 KB)
	 * 								 |
	 * 								 v
	 * -----------------------------------
	 * |      |                      | X
	 * -----------------------------------
	 * 	 	  ^                        ^
	 *        |                        |
	 *		we are                  we save
	 *   writing here           here the sockaddr
	 *     our data                  struct
	 */

	/* If we are not able to save the sockaddr return an empty parameter. */
	if(bpf_probe_read_user((void *)&auxmap->data[MAX_PARAM_SIZE],
	                       SAFE_ACCESS(addrlen),
	                       (void *)sockaddr_pointer) ||
	   addrlen == 0) {
		push__param_len(auxmap->data, &auxmap->lengths_pos, 0);
		return;
	}

	/* Save the pointer to the sockaddr struct in the stack. */
	struct sockaddr *sockaddr = (struct sockaddr *)&auxmap->data[MAX_PARAM_SIZE];
	uint16_t socket_family = sockaddr->sa_family;

	switch(socket_family) {
	case AF_INET: {
		/* Map the user-provided address to a sockaddr_in. */
		struct sockaddr_in *sockaddr_in = (struct sockaddr_in *)sockaddr;

		/* Copy address and port into the stack. */
		uint32_t ipv4 = sockaddr_in->sin_addr.s_addr;
		uint16_t port = sockaddr_in->sin_port;

		/* Pack the sockaddr info:
		 * - socket family.
		 * - ipv4.
		 * - port.
		 */
		push__u8(auxmap->data, &auxmap->payload_pos, socket_family_to_scap(socket_family));
		push__u32(auxmap->data, &auxmap->payload_pos, ipv4);
		push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port));
		final_param_len = FAMILY_SIZE + IPV4_SIZE + PORT_SIZE;
		break;
	}

	case AF_INET6: {
		/* Map the user-provided address to a sockaddr_in6. */
		struct sockaddr_in6 *sockaddr_in6 = (struct sockaddr_in6 *)sockaddr;

		/* Copy address and port into the stack. */
		uint32_t ipv6[4] = {0, 0, 0, 0};
		__builtin_memcpy(&ipv6, sockaddr_in6->sin6_addr.in6_u.u6_addr32, 16);
		uint16_t port = sockaddr_in6->sin6_port;

		/* Pack the sockaddr info:
		 * - socket family.
		 * - dest_ipv6.
		 * - dest_port.
		 */
		push__u8(auxmap->data, &auxmap->payload_pos, socket_family_to_scap(socket_family));
		push__ipv6(auxmap->data, &auxmap->payload_pos, ipv6);
		push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port));
		final_param_len = FAMILY_SIZE + IPV6_SIZE + PORT_SIZE;
		break;
	}

	case AF_UNIX: {
		/* Map the user-provided address to a sockaddr_un. */
		struct sockaddr_un *sockaddr_un = (struct sockaddr_un *)sockaddr;

		/* Starting at `sockaddr_un` we have the socket family and after it
		 * the `sun_path`.
		 *
		 * Please note exceptions in the `sun_path`:
		 * Taken from: https://man7.org/linux/man-pages/man7/unix.7.html
		 *
		 * An `abstract socket address` is distinguished (from a
		 * pathname socket) by the fact that sun_path[0] is a null byte
		 * ('\0').
		 */

		/* Check the exact point in which we have to start reading our path. */
		unsigned long start_reading_point;
		/* We skip the two bytes of socket family. */
		char first_path_byte = *(char *)sockaddr_un->sun_path;
		if(first_path_byte == '\0') {
			/* This is an abstract socket address, we need to skip the initial `\0`. */
			start_reading_point = (unsigned long)sockaddr_un->sun_path + 1;
		} else {
			start_reading_point = (unsigned long)sockaddr_un->sun_path;
		}

		/* Pack the sockaddr info:
		 * - socket family.
		 * - socket_unix_path (sun_path).
		 */
		push__u8(auxmap->data, &auxmap->payload_pos, socket_family_to_scap(socket_family));
		uint16_t written_bytes = push__charbuf(auxmap->data,
		                                       &auxmap->payload_pos,
		                                       start_reading_point,
		                                       MAX_UNIX_SOCKET_PATH,
		                                       KERNEL);
		final_param_len = FAMILY_SIZE + written_bytes;
		break;
	}

	default:
		final_param_len = 0;
		break;
	}
	push__param_len(auxmap->data, &auxmap->lengths_pos, final_param_len);
}

/**
 * @brief Store socktuple info taken from kernel socket.
 * We prefer extracting data directly from the kernel to
 * obtain more precise information.
 *
 * Please note:
 * In outbound connections `local` is the src while `remote` is the dest.
 * In inbound connections vice versa.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param socket_fd socket from which we extract information about the tuple.
 * @param direction specifies the connection direction.
 * @param usrsockaddr pointer to user provided sock address.
 */
static __always_inline void auxmap__store_socktuple_param(struct auxiliary_map *auxmap,
                                                          uint32_t socket_fd,
                                                          int direction,
                                                          struct sockaddr *usrsockaddr) {
	uint16_t final_param_len = 0;

	/* Get the socket family directly from the socket */
	uint16_t socket_family = 0;
	struct file *file = extract__file_struct_from_fd(socket_fd);
	struct socket *socket = extract__socket_from_file(file);
	if(socket == NULL) {
		auxmap__store_empty_param(auxmap);
		return;
	}
	struct sock *sk = BPF_CORE_READ(socket, sk);
	if(sk == NULL) {
		auxmap__store_empty_param(auxmap);
		return;
	}
	BPF_CORE_READ_INTO(&socket_family, sk, __sk_common.skc_family);

	switch(socket_family) {
	case AF_INET: {
		struct inet_sock *inet = (struct inet_sock *)sk;

		uint32_t ipv4_local = 0;
		uint16_t port_local = 0;
		uint32_t ipv4_remote = 0;
		uint16_t port_remote = 0;
		BPF_CORE_READ_INTO(&ipv4_local, inet, inet_saddr);
		BPF_CORE_READ_INTO(&port_local, inet, inet_sport);
		BPF_CORE_READ_INTO(&ipv4_remote, sk, __sk_common.skc_daddr);
		BPF_CORE_READ_INTO(&port_remote, sk, __sk_common.skc_dport);

		/* Kernel doesn't always fill sk->__sk_common in sendto and sendmsg syscalls (as in the case
		 * of an UDP connection). We fallback to the address from userspace when the kernel-provided
		 * address is NULL */
		if(port_remote == 0 && usrsockaddr != NULL) {
			struct sockaddr_in usrsockaddr_in = {};
			bpf_probe_read_user(&usrsockaddr_in,
			                    bpf_core_type_size(struct sockaddr_in),
			                    (void *)usrsockaddr);
			ipv4_remote = usrsockaddr_in.sin_addr.s_addr;
			port_remote = usrsockaddr_in.sin_port;
		}

		/* Pack the tuple info:
		 * - socket family
		 * - src_ipv4
		 * - src_port
		 * - dest_ipv4
		 * - dest_port
		 */
		push__u8(auxmap->data, &auxmap->payload_pos, socket_family_to_scap(socket_family));

		if(direction == OUTBOUND) {
			push__u32(auxmap->data, &auxmap->payload_pos, ipv4_local);
			push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port_local));
			push__u32(auxmap->data, &auxmap->payload_pos, ipv4_remote);
			push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port_remote));
		} else {
			push__u32(auxmap->data, &auxmap->payload_pos, ipv4_remote);
			push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port_remote));
			push__u32(auxmap->data, &auxmap->payload_pos, ipv4_local);
			push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port_local));
		}

		final_param_len = FAMILY_SIZE + IPV4_SIZE + PORT_SIZE + IPV4_SIZE + PORT_SIZE;
		break;
	}

	case AF_INET6: {
		struct inet_sock *inet = (struct inet_sock *)sk;

		uint32_t ipv6_local[4] = {0, 0, 0, 0};
		uint16_t port_local = 0;
		uint32_t ipv6_remote[4] = {0, 0, 0, 0};
		uint16_t port_remote = 0;

		BPF_CORE_READ_INTO(&ipv6_local, inet, pinet6, saddr);
		BPF_CORE_READ_INTO(&port_local, inet, inet_sport);
		BPF_CORE_READ_INTO(&ipv6_remote, sk, __sk_common.skc_v6_daddr);
		BPF_CORE_READ_INTO(&port_remote, sk, __sk_common.skc_dport);

		/* Kernel doesn't always fill sk->__sk_common in sendto and sendmsg syscalls (as in the case
		 * of an UDP connection). We fallback to the address from userspace when the kernel-provided
		 * address is NULL */
		if(port_remote == 0 && usrsockaddr != NULL) {
			struct sockaddr_in6 usrsockaddr_in6 = {};
			bpf_probe_read_user(&usrsockaddr_in6,
			                    bpf_core_type_size(struct sockaddr_in6),
			                    (void *)usrsockaddr);
			bpf_probe_read_kernel(&ipv6_remote,
			                      sizeof(uint32_t) * 4,
			                      usrsockaddr_in6.sin6_addr.in6_u.u6_addr32);
			port_remote = usrsockaddr_in6.sin6_port;
		}

		/* Pack the tuple info:
		 * - socket family
		 * - src_ipv6
		 * - src_port
		 * - dest_ipv6
		 * - dest_port
		 */
		push__u8(auxmap->data, &auxmap->payload_pos, socket_family_to_scap(socket_family));

		if(direction == OUTBOUND) {
			push__ipv6(auxmap->data, &auxmap->payload_pos, ipv6_local);
			push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port_local));
			push__ipv6(auxmap->data, &auxmap->payload_pos, ipv6_remote);
			push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port_remote));
		} else {
			push__ipv6(auxmap->data, &auxmap->payload_pos, ipv6_remote);
			push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port_remote));
			push__ipv6(auxmap->data, &auxmap->payload_pos, ipv6_local);
			push__u16(auxmap->data, &auxmap->payload_pos, ntohs(port_local));
		}
		final_param_len = FAMILY_SIZE + IPV6_SIZE + PORT_SIZE + IPV6_SIZE + PORT_SIZE;
		break;
	}

	case AF_UNIX: {
		struct unix_sock *socket_local = (struct unix_sock *)sk;
		struct unix_sock *socket_peer = (struct unix_sock *)BPF_CORE_READ(socket_local, peer);
		struct sockaddr_un usrsockaddr_un = {};
		char *path = NULL;

		/* Pack the tuple info:
		 * - socket family.
		 * - dest OS pointer.
		 * - src OS pointer.
		 * - dest unix_path.
		 */
		push__u8(auxmap->data, &auxmap->payload_pos, socket_family_to_scap(socket_family));
		if(direction == OUTBOUND) {
			push__u64(auxmap->data, &auxmap->payload_pos, (uint64_t)socket_peer);
			push__u64(auxmap->data, &auxmap->payload_pos, (uint64_t)socket_local);
			if(socket_peer == NULL && usrsockaddr != NULL) {
				bpf_probe_read_user(&usrsockaddr_un,
				                    bpf_core_type_size(struct sockaddr_un),
				                    (void *)usrsockaddr);
				path = usrsockaddr_un.sun_path;
			} else {
				path = BPF_CORE_READ(socket_peer, addr, name[0].sun_path);
			}
		} else {
			push__u64(auxmap->data, &auxmap->payload_pos, (uint64_t)socket_local);
			push__u64(auxmap->data, &auxmap->payload_pos, (uint64_t)socket_peer);
			path = BPF_CORE_READ(socket_local, addr, name[0].sun_path);
		}

		if(path[0] == '\0') {
			/* Please note exceptions in the `sun_path`:
			 * Taken from: https://man7.org/linux/man-pages/man7/unix.7.html
			 *
			 * An `abstract socket address` is distinguished (from a
			 * pathname socket) by the fact that sun_path[0] is a null byte
			 * ('\0').
			 *
			 * So in this case, we need to skip the initial `\0`.
			 */
			path++;
		}

		uint16_t written_bytes = push__charbuf(auxmap->data,
		                                       &auxmap->payload_pos,
		                                       (unsigned long)path,
		                                       MAX_UNIX_SOCKET_PATH,
		                                       KERNEL);
		final_param_len = FAMILY_SIZE + KERNEL_POINTER + KERNEL_POINTER + written_bytes;
		break;
	}

	default:
		final_param_len = 0;
		break;
	}

	// if we are not able to catch correct programs we push an empty param.
	push__param_len(auxmap->data, &auxmap->lengths_pos, final_param_len);
}

/**
 * @brief Store a sockopt param. Right now used by `setsockopt` syscall.
 * A sockopt is a `PT_DYN` param composed of:
 * - 1 byte for a scap code that indicates the type of option.
 * - variable number of bytes according to the option involved (This is
 *   why this param is marked as `PT_DYN` in the event table).
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param level protocol level
 * @param optname type of option
 * @param option_len actual len of the option
 * @param optval pointer to the option value
 */
static __always_inline void auxmap__store_sockopt_param(struct auxiliary_map *auxmap,
                                                        int level,
                                                        int optname,
                                                        uint16_t option_len,
                                                        unsigned long optval) {
	/* We use a signed int because in some case we have to convert it to a negative value. */
	int32_t val32 = 0;
	uint64_t val64 = 0;
	struct modern_bpf__kernel_timex_timeval tv;
	uint16_t total_size_to_push = sizeof(uint8_t); /* 1 byte for the PPM type. */

	/* Levels different from `SOL_SOCKET` are not supported
	 * right now.
	 */
	if(level != SOL_SOCKET) {
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_SOCKOPT_IDX_UNKNOWN);
		total_size_to_push +=
		        push__bytebuf(auxmap->data, &auxmap->payload_pos, optval, option_len, USER);
		push__param_len(auxmap->data, &auxmap->lengths_pos, total_size_to_push);
		return;
	}

	switch(optname) {
	case SO_ERROR:
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_SOCKOPT_IDX_ERRNO);
		bpf_probe_read_user((void *)&val32, sizeof(val32), (void *)optval);
		push__s64(auxmap->data, &auxmap->payload_pos, (int64_t)-val32);
		total_size_to_push += sizeof(int64_t);
		break;

	case SO_RCVTIMEO_OLD:
	case SO_RCVTIMEO_NEW:
	case SO_SNDTIMEO_OLD:
	case SO_SNDTIMEO_NEW:
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_SOCKOPT_IDX_TIMEVAL);
		bpf_probe_read_user((void *)&tv, sizeof(tv), (void *)optval);
		push__u64(auxmap->data,
		          &auxmap->payload_pos,
		          tv.tv_sec * SEC_FACTOR + tv.tv_usec * USEC_FACTOR);
		total_size_to_push += sizeof(uint64_t);
		break;

	case SO_COOKIE:
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_SOCKOPT_IDX_UINT64);
		bpf_probe_read_user((void *)&val64, sizeof(val64), (void *)optval);
		push__u64(auxmap->data, &auxmap->payload_pos, val64);
		total_size_to_push += sizeof(uint64_t);
		break;

	case SO_DEBUG:
	case SO_REUSEADDR:
	case SO_TYPE:
	case SO_DONTROUTE:
	case SO_BROADCAST:
	case SO_SNDBUF:
	case SO_RCVBUF:
	case SO_SNDBUFFORCE:
	case SO_RCVBUFFORCE:
	case SO_KEEPALIVE:
	case SO_OOBINLINE:
	case SO_NO_CHECK:
	case SO_PRIORITY:
	case SO_BSDCOMPAT:
	case SO_REUSEPORT:
	case SO_PASSCRED:
	case SO_RCVLOWAT:
	case SO_SNDLOWAT:
	case SO_SECURITY_AUTHENTICATION:
	case SO_SECURITY_ENCRYPTION_TRANSPORT:
	case SO_SECURITY_ENCRYPTION_NETWORK:
	case SO_BINDTODEVICE:
	case SO_DETACH_FILTER:
	case SO_TIMESTAMP:
	case SO_ACCEPTCONN:
	case SO_PEERSEC:
	case SO_PASSSEC:
	case SO_TIMESTAMPNS:
	case SO_MARK:
	case SO_TIMESTAMPING:
	case SO_PROTOCOL:
	case SO_DOMAIN:
	case SO_RXQ_OVFL:
	case SO_WIFI_STATUS:
	case SO_PEEK_OFF:
	case SO_NOFCS:
	case SO_LOCK_FILTER:
	case SO_SELECT_ERR_QUEUE:
	case SO_BUSY_POLL:
	case SO_MAX_PACING_RATE:
	case SO_BPF_EXTENSIONS:
	case SO_INCOMING_CPU:
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_SOCKOPT_IDX_UINT32);
		bpf_probe_read_user((void *)&val32, sizeof(val32), (void *)optval);
		push__u32(auxmap->data, &auxmap->payload_pos, val32);
		total_size_to_push += sizeof(uint32_t);
		break;

	default:
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_SOCKOPT_IDX_UNKNOWN);
		total_size_to_push +=
		        push__bytebuf(auxmap->data, &auxmap->payload_pos, optval, option_len, USER);
		break;
	}

	push__param_len(auxmap->data, &auxmap->lengths_pos, total_size_to_push);
}

static __always_inline void auxmap__store_iovec_size_param_64(struct auxiliary_map *auxmap,
                                                              unsigned long iov_pointer,
                                                              unsigned long iov_cnt) {
	/* We use the second part of our auxmap as a scratch space. */
	uint32_t total_iovec_size = iov_cnt * bpf_core_type_size(struct iovec);
	if(bpf_probe_read_user((void *)&auxmap->data[MAX_PARAM_SIZE],
	                       SAFE_ACCESS(total_iovec_size),
	                       (void *)iov_pointer)) {
		auxmap__store_u32_param(auxmap, 0);
		return;
	}

	uint32_t total_size_to_read = 0;

	/* Pointer to iovec structs */
	const struct iovec *iovec = (const struct iovec *)&auxmap->data[MAX_PARAM_SIZE];
	for(int j = 0; j < MAX_IOVCNT; j++) {
		if(j == iov_cnt) {
			break;
		}
		total_size_to_read += iovec[j].iov_len;
	}
	auxmap__store_u32_param(auxmap, total_size_to_read);
}

static __always_inline void auxmap__store_iovec_size_param_32(struct auxiliary_map *auxmap,
                                                              unsigned long iov_pointer,
                                                              unsigned long iov_cnt) {
	/* We use the second part of our auxmap as a scratch space. */
	uint32_t total_iovec_size = iov_cnt * bpf_core_type_size(struct compat_iovec);
	if(bpf_probe_read_user((void *)&auxmap->data[MAX_PARAM_SIZE],
	                       SAFE_ACCESS(total_iovec_size),
	                       (void *)iov_pointer)) {
		auxmap__store_u32_param(auxmap, 0);
		return;
	}

	uint32_t total_size_to_read = 0;

	/* Pointer to iovec structs */
	const struct compat_iovec *iovec = (const struct compat_iovec *)&auxmap->data[MAX_PARAM_SIZE];
	for(int j = 0; j < MAX_IOVCNT; j++) {
		if(j == iov_cnt) {
			break;
		}
		total_size_to_read += iovec[j].iov_len;
	}
	auxmap__store_u32_param(auxmap, total_size_to_read);
}

/**
 * @brief Store the size of a message extracted from an `iovec` struct array.
 * Please note: the size is an unsigned 32 bit value so
 * internally this helper use the `auxmap__store_u32_param()`
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param iov_pointer pointer to `iovec` struct array.
 * @param iov_cnt number of `iovec` structs to be read from userspace.
 */
static __always_inline void auxmap__store_iovec_size_param(struct auxiliary_map *auxmap,
                                                           unsigned long iov_pointer,
                                                           unsigned long iov_cnt) {
	/* The loops below exit on `j == iov_cnt`, so the verifier leaves them with one state per
	 * exact iov_cnt value (0..MAX_IOVCNT-1). The verifier links registers that hold the same
	 * value through a shared scalar id, so without this barrier the exact value would also flow
	 * into the caller's copy of iov_cnt, and the caller would verify its remaining code once
	 * per value. On kernel 7.0 this pushed sendmmsg_x over the 1M processed-instruction limit.
	 * An ALU instruction gives the register a new id, which breaks the link. */
	asm volatile("%[x] |= 0" : [x] "+r"(iov_cnt));
	if(!bpf_in_ia32_syscall()) {
		auxmap__store_iovec_size_param_64(auxmap, iov_pointer, iov_cnt);
	} else {
		auxmap__store_iovec_size_param_32(auxmap, iov_pointer, iov_cnt);
	}
}

/**
 * @brief Store a message extracted from an `iovec` struct array.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param iov_pointer pointer to `iovec` struct array.
 * @param iov_cnt number of `iovec` structs to be read from userspace.
 * @param len_to_read imposed snaplen.
 */
static __always_inline void auxmap__store_iovec_data_param_64(struct auxiliary_map *auxmap,
                                                              unsigned long iov_pointer,
                                                              unsigned long iov_cnt,
                                                              unsigned long len_to_read) {
	/* We use the second part of our auxmap as a scratch space. */
	unsigned long total_iovec_size = iov_cnt * bpf_core_type_size(struct iovec);

	if(bpf_probe_read_user((void *)&auxmap->data[MAX_PARAM_SIZE],
	                       SAFE_ACCESS(total_iovec_size),
	                       (void *)iov_pointer)) {
		/* in case of NULL iovec vector we return an empty param */
		push__param_len(auxmap->data, &auxmap->lengths_pos, 0);
		return;
	}

	unsigned long total_size_to_read = 0;

	/* Pointer to iovec structs */
	const struct iovec *iovec = (const struct iovec *)&auxmap->data[MAX_PARAM_SIZE];
	uint64_t initial_payload_pos = auxmap->payload_pos;
	for(int j = 0; j < MAX_IOVCNT; j++) {
		if(total_size_to_read > len_to_read) {
			/* If we break here it could be that `payload_pos` overcame the max `len_to_read` for
			 * this reason we have an enforcement after the for loop.
			 */
			total_size_to_read = len_to_read;
			break;
		}

		if(j == iov_cnt) {
			break;
		}

		uint16_t bytes_read = push__bytebuf(auxmap->data,
		                                    &auxmap->payload_pos,
		                                    (unsigned long)iovec[j].iov_base,
		                                    iovec[j].iov_len,
		                                    USER);
		if(!bytes_read) {
			push__param_len(auxmap->data, &auxmap->lengths_pos, total_size_to_read);
			return;
		}
		total_size_to_read += bytes_read;
	}
	/* We need this enforcement to be sure that we don't overcome the max `len_to_read` */
	auxmap->payload_pos = initial_payload_pos + total_size_to_read;
	push__param_len(auxmap->data, &auxmap->lengths_pos, total_size_to_read);
}

static __always_inline void auxmap__store_iovec_data_param_32(struct auxiliary_map *auxmap,
                                                              unsigned long iov_pointer,
                                                              unsigned long iov_cnt,
                                                              unsigned long len_to_read) {
	/* We use the second part of our auxmap as a scratch space. */
	unsigned long total_iovec_size = iov_cnt * bpf_core_type_size(struct compat_iovec);

	if(bpf_probe_read_user((void *)&auxmap->data[MAX_PARAM_SIZE],
	                       SAFE_ACCESS(total_iovec_size),
	                       (void *)iov_pointer)) {
		/* in case of NULL iovec vector we return an empty param */
		push__param_len(auxmap->data, &auxmap->lengths_pos, 0);
		return;
	}

	unsigned long total_size_to_read = 0;

	/* Pointer to iovec structs */
	const struct compat_iovec *compat_iovec =
	        (const struct compat_iovec *)&auxmap->data[MAX_PARAM_SIZE];
	uint64_t initial_payload_pos = auxmap->payload_pos;
	for(int j = 0; j < MAX_IOVCNT; j++) {
		if(total_size_to_read > len_to_read) {
			/* If we break here it could be that `payload_pos` overcame the max `len_to_read` for
			 * this reason we have an enforcement after the for loop.
			 */
			total_size_to_read = len_to_read;
			break;
		}

		if(j == iov_cnt) {
			break;
		}

		uint16_t bytes_read = push__bytebuf(auxmap->data,
		                                    &auxmap->payload_pos,
		                                    (unsigned long)compat_iovec[j].iov_base,
		                                    compat_iovec[j].iov_len,
		                                    USER);
		if(!bytes_read) {
			push__param_len(auxmap->data, &auxmap->lengths_pos, total_size_to_read);
			return;
		}
		total_size_to_read += bytes_read;
	}
	/* We need this enforcement to be sure that we don't overcome the max `len_to_read` */
	auxmap->payload_pos = initial_payload_pos + total_size_to_read;
	push__param_len(auxmap->data, &auxmap->lengths_pos, total_size_to_read);
}

static __always_inline void auxmap__store_iovec_data_param(struct auxiliary_map *auxmap,
                                                           unsigned long iov_pointer,
                                                           unsigned long iov_cnt,
                                                           unsigned long len_to_read) {
	if(!bpf_in_ia32_syscall()) {
		auxmap__store_iovec_data_param_64(auxmap, iov_pointer, iov_cnt, len_to_read);
	} else {
		auxmap__store_iovec_data_param_32(auxmap, iov_pointer, iov_cnt, len_to_read);
	}
}

/* bpf_loop()-based variant of the native iovec data store, for use inside the
 * sendmmsg_x/recvmmsg_x bpf_loop callbacks.
 *
 * The plain for(j < MAX_IOVCNT) loop in auxmap__store_iovec_data_param_64 is a
 * bounded loop. When it sits inside a bpf_loop callback, stricter kernel
 * verifiers re-explore the whole 32-iteration loop on every fixed-point pass of
 * the outer callback, multiplying processed instructions. Replacing it with a
 * bpf_loop helper makes the verifier check the per-iteration body once instead,
 * collapsing that multiplication and keeping the program under the
 * processed-instruction limit.
 *
 * The loop callback cannot carry a map-value (auxmap) pointer through the
 * bpf_loop context, so it re-fetches this build's segment via auxmap__owned()
 * and re-derives the iovec scratch area. It must not use auxmap__get(): that
 * claims a segment, and the one it claims is the first free slot, which is this
 * build's only when the build holds the first slot. Mutable loop state lives in
 * the context. */
typedef struct {
	unsigned long iov_cnt;
	unsigned long len_to_read;
	unsigned long total_size_to_read;
} iovec_data_loop_ctx_t;

static long iovec_data_loop_callback(uint32_t index, void *ctx) {
	iovec_data_loop_ctx_t *c = (iovec_data_loop_ctx_t *)ctx;

	if(index >= c->iov_cnt) {
		return 1;
	}

	struct auxiliary_map *auxmap = auxmap__owned();
	if(!auxmap) {
		return 1;
	}

	/* Mask the index so the verifier can bound the map-value access. */
	uint32_t j = index & (MAX_IOVCNT - 1);
	const struct iovec *iovec = (const struct iovec *)&auxmap->data[MAX_PARAM_SIZE];

	uint16_t bytes_read = push__bytebuf(auxmap->data,
	                                    &auxmap->payload_pos,
	                                    (unsigned long)iovec[j].iov_base,
	                                    iovec[j].iov_len,
	                                    USER);
	if(!bytes_read) {
		return 1;
	}
	c->total_size_to_read += bytes_read;

	/* Check this here and not at the start of the next iteration. Some kernels (e.g. 6.1) verify
	 * the callback as if it ran only once: there the total would always be 0, and the verifier
	 * would remove the check as dead code. */
	return c->total_size_to_read >= c->len_to_read;
}

static __noinline void auxmap__store_iovec_data_param_64_bpf_loop(struct auxiliary_map *auxmap,
                                                                  unsigned long iov_pointer,
                                                                  unsigned long iov_cnt,
                                                                  unsigned long len_to_read) {
	/* We use the second part of our auxmap as a scratch space. */
	unsigned long total_iovec_size = iov_cnt * bpf_core_type_size(struct iovec);

	if(bpf_probe_read_user((void *)&auxmap->data[MAX_PARAM_SIZE],
	                       SAFE_ACCESS(total_iovec_size),
	                       (void *)iov_pointer)) {
		/* in case of NULL iovec vector we return an empty param */
		push__param_len(auxmap->data, &auxmap->lengths_pos, 0);
		return;
	}

	uint64_t initial_payload_pos = auxmap->payload_pos;
	iovec_data_loop_ctx_t ctx = {
	        .iov_cnt = iov_cnt,
	        .len_to_read = len_to_read,
	        .total_size_to_read = 0,
	};

	bpf_loop(MAX_IOVCNT, iovec_data_loop_callback, &ctx, 0);

	/* The last iovec we read could have overcome the max `len_to_read`. A failed read doesn't move
	 * `payload_pos`, so this is correct also when we stopped on one. */
	if(ctx.total_size_to_read > len_to_read) {
		ctx.total_size_to_read = len_to_read;
	}
	auxmap->payload_pos = initial_payload_pos + ctx.total_size_to_read;
	push__param_len(auxmap->data, &auxmap->lengths_pos, ctx.total_size_to_read);
}

/* Native bpf_loop iovec store wrapped in a __noinline boundary. handle_exit()
 * for sendmmsg_x/recvmmsg_x runs as a bpf_loop callback, and stricter verifiers
 * re-explore everything INLINED into that callback on every SCC fixed-point
 * pass. Keeping the ia32 dispatch and the bpf_loop call behind a __noinline
 * function means they are verified once instead of being multiplied by that
 * re-exploration — which is what keeps the program under the 1M
 * processed-instruction limit. */
static __noinline void auxmap__store_iovec_data_param_mmsg_bpf_loop(struct auxiliary_map *auxmap,
                                                                    unsigned long iov_pointer,
                                                                    unsigned long iov_cnt,
                                                                    unsigned long len_to_read) {
	if(bpf_in_ia32_syscall()) {
		/* ia32 (compat) path keeps the bounded for-loop (rare; compat layout). */
		auxmap__store_iovec_data_param_32(auxmap, iov_pointer, iov_cnt, len_to_read);
	} else {
		auxmap__store_iovec_data_param_64_bpf_loop(auxmap, iov_pointer, iov_cnt, len_to_read);
	}
}

/* Defined later in this header; used by the selector below for the legacy path. */
static __noinline void auxmap__store_iovec_data_param_noinline(struct auxiliary_map *auxmap,
                                                               unsigned long iov_pointer,
                                                               unsigned long iov_cnt,
                                                               unsigned long len_to_read);

/* mmsg iovec data store selector. handle_exit() is shared by the bpf_loop
 * programs (sendmmsg_x/recvmmsg_x, loaded only when the bpf_loop helper is
 * available) and the legacy single-message programs
 * (sendmmsg_old_x/recvmmsg_old_x, loaded when it is NOT).
 *
 * `use_bpf_loop` is a compile-time constant supplied by each caller, NOT a CO-RE
 * feature probe: some kernels expose BPF_FUNC_loop in their BTF enum without
 * implementing the helper, so bpf_core_enum_value_exists() would wrongly route
 * the legacy program through bpf_loop and fail to load with "invalid func
 * unknown#181". Because the constant is propagated through this __always_inline
 * selector, it collapses to a single call to the matching __noinline store: the
 * legacy program references only the for-loop store (never the bpf_loop helper,
 * independent of BTF), while the bpf_loop program keeps the __noinline boundary
 * that bounds its verifier work. The legacy path handles a single message and is
 * not subject to the SCC blowup, so the for-loop store is correct there. */
static __always_inline void auxmap__store_iovec_data_param_mmsg(struct auxiliary_map *auxmap,
                                                                unsigned long iov_pointer,
                                                                unsigned long iov_cnt,
                                                                unsigned long len_to_read,
                                                                bool use_bpf_loop) {
	if(use_bpf_loop) {
		auxmap__store_iovec_data_param_mmsg_bpf_loop(auxmap, iov_pointer, iov_cnt, len_to_read);
	} else {
		auxmap__store_iovec_data_param_noinline(auxmap, iov_pointer, iov_cnt, len_to_read);
	}
}

/**
 * @brief Store the size extracted from a `user_msghdr` struct.
 * Please note: the size is an unsigned 32 bit value so
 * internally this helper use the `auxmap__store_u32_param()`
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param msghdr_pointer pointer to `user_msghdr` struct.
 */
static __always_inline void auxmap__store_msghdr_size_param(struct auxiliary_map *auxmap,
                                                            unsigned long msghdr_pointer) {
	/* Read the usr_msghdr struct into the stack, if we fail,
	 * we return 0.
	 */
	struct user_msghdr msghdr = {0};
	if(extract__msghdr(&msghdr, msghdr_pointer)) {
		auxmap__store_u32_param(auxmap, 0);
		return;
	}

	auxmap__store_iovec_size_param(auxmap, (unsigned long)msghdr.msg_iov, msghdr.msg_iovlen);
}

/**
 * @brief Store a message extracted from a `user_msghdr` struct.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param msghdr_pointer pointer to `user_msghdr` struct.
 * @param len_to_read imposed snaplen.
 *
 * @return the `user_msghdr` struct that has been read.
 */
static __always_inline struct user_msghdr auxmap__store_msghdr_data_param(
        struct auxiliary_map *auxmap,
        unsigned long msghdr_pointer,
        unsigned long len_to_read) {
	/* Read the usr_msghdr struct into the stack, if we fail,
	 * we return an empty param.
	 */
	struct user_msghdr msghdr = {0};
	if(extract__msghdr(&msghdr, msghdr_pointer)) {
		/* in case of NULL msghdr we return an empty param */
		push__param_len(auxmap->data, &auxmap->lengths_pos, 0);
		return msghdr;
	}

	auxmap__store_iovec_data_param(auxmap,
	                               (unsigned long)msghdr.msg_iov,
	                               msghdr.msg_iovlen,
	                               len_to_read);
	return msghdr;
}

/**
 * @brief Store ptrace addr param. This helper is used by ptrace syscall.
 *  This param is of type `PT_DYN` and it is composed of:
 * - 1 byte: a scap code that indicates how the ptrace addr param is sent to userspace.
 *   As in the old probe we send only params of type `PPM_PTRACE_IDX_UINT64`.
 * - 8 byte: the ptrace addr value sent as a `PT_UINT64`.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param ret return value to understand which action we have to perform.
 * @param addr_pointer pointer to the `addr` param taken from syscall registers.
 */
static __always_inline void auxmap__store_ptrace_addr_param(struct auxiliary_map *auxmap,
                                                            long ret,
                                                            uint64_t addr_pointer) {
	push__u8(auxmap->data, &auxmap->payload_pos, PPM_PTRACE_IDX_UINT64);

	/* The syscall is failed. */
	if(ret < 0) {
		/* We push `0` in case of failure. */
		push__u64(auxmap->data, &auxmap->payload_pos, 0);
	} else {
		/* We send the addr pointer as a uint64_t */
		push__u64(auxmap->data, &auxmap->payload_pos, addr_pointer);
	}
	push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(uint8_t) + sizeof(uint64_t));
}

/**
 * @brief Store ptrace data param. This helper is used by ptrace syscall.
 *  This param is of type `PT_DYN` and it is composed of:
 * - 1 byte: a scap code that indicates how the ptrace data param is sent to userspace.
 * - a variable size part according to the `ptrace_req`
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param ret return value to understand which action we have to perform.
 * @param ptrace_req ptrace request converted in the scap format.
 * @param data_pointer pointer to the `data` param taken from syscall registers.
 */
static __always_inline void auxmap__store_ptrace_data_param(struct auxiliary_map *auxmap,
                                                            long ret,
                                                            uint16_t ptrace_req,
                                                            uint64_t data_pointer) {
	/* The syscall is failed. */
	if(ret < 0) {
		/* We push `0` in case of failure. */
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_PTRACE_IDX_UINT64);
		push__u64(auxmap->data, &auxmap->payload_pos, 0);
		push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(uint8_t) + sizeof(uint64_t));
		return;
	}

	uint64_t dest = 0;
	uint16_t total_size_to_push = sizeof(uint8_t); /* 1 byte for the PPM type. */
	switch(ptrace_req) {
	case PPM_PTRACE_PEEKTEXT:
	case PPM_PTRACE_PEEKDATA:
	case PPM_PTRACE_PEEKUSR:
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_PTRACE_IDX_UINT64);
		bpf_probe_read_user((void *)&dest, sizeof(dest), (void *)data_pointer);
		push__u64(auxmap->data, &auxmap->payload_pos, dest);
		total_size_to_push += sizeof(uint64_t);
		break;

	case PPM_PTRACE_CONT:
	case PPM_PTRACE_SINGLESTEP:
	case PPM_PTRACE_DETACH:
	case PPM_PTRACE_SYSCALL:
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_PTRACE_IDX_SIGTYPE);
		push__u8(auxmap->data, &auxmap->payload_pos, data_pointer);
		total_size_to_push += sizeof(uint8_t);
		break;

	case PPM_PTRACE_ATTACH:
	case PPM_PTRACE_TRACEME:
	case PPM_PTRACE_POKETEXT:
	case PPM_PTRACE_POKEDATA:
	case PPM_PTRACE_POKEUSR:
	default:
		push__u8(auxmap->data, &auxmap->payload_pos, PPM_PTRACE_IDX_UINT64);
		push__u64(auxmap->data, &auxmap->payload_pos, data_pointer);
		total_size_to_push += sizeof(uint64_t);
		break;
	}
	push__param_len(auxmap->data, &auxmap->lengths_pos, total_size_to_push);
}

/**
 * @brief Store a keyctl arg as PT_DYN.
 *  Wire format: 1-byte index (PPM_KEYCTL_IDX_INT64 or PPM_KEYCTL_IDX_CHARBUF) + value.
 *  For INT64: val is cast to int64_t and stored as 8 bytes.
 *  For CHARBUF: val is treated as a user-space pointer to a null-terminated string.
 */
static __always_inline void auxmap__store_keyctl_param(struct auxiliary_map *auxmap,
                                                       uint8_t idx,
                                                       unsigned long val) {
	switch(idx) {
	case PPM_KEYCTL_IDX_CHARBUF: {
		push__u8(auxmap->data, &auxmap->payload_pos, idx);
		uint16_t charbuf_len = 0;
		if(val) {
			charbuf_len = push__charbuf(auxmap->data, &auxmap->payload_pos, val, MAX_PATH, USER);
		}
		push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(uint8_t) + charbuf_len);
		break;
	}
	case PPM_KEYCTL_IDX_INT64:
		push__u8(auxmap->data, &auxmap->payload_pos, idx);
		push__s64(auxmap->data, &auxmap->payload_pos, (int64_t)val);
		push__param_len(auxmap->data, &auxmap->lengths_pos, sizeof(uint8_t) + sizeof(int64_t));
		break;
	default:
		push__param_len(auxmap->data, &auxmap->lengths_pos, 0);
		break;
	}
}

/**
 * @brief Store in the auxamp all data relative to a particular
 * `cgroup` subsystem. Data are stored in the following format:
 *
 * `cgroup_subsys_name=cgroup_path`
 *
 * Please note: This function is used only internally by `auxmap__store_cgroups_param`.
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param task pointer to the current task struct.
 * @param cgrp_sub_id enum taken from vmlinux `cgroup_subsys_id`.
 * @return total len written in the aux map for this `cgroup` subsystem.
 */
static __always_inline uint16_t store_cgroup_subsys(struct auxiliary_map *auxmap,
                                                    struct task_struct *task,
                                                    enum cgroup_subsys_id cgrp_sub_id) {
	uint16_t total_size = 0;

	/* Write cgroup subsystem name + '=' into the aux map (example "cpuset="). */
	const char *cgroup_subsys_name_ptr;
	BPF_CORE_READ_INTO(&cgroup_subsys_name_ptr, task, cgroups, subsys[cgrp_sub_id], ss, name);
	/* This could be 0.*/
	total_size += push__charbuf(auxmap->data,
	                            &auxmap->payload_pos,
	                            (unsigned long)cgroup_subsys_name_ptr,
	                            MAX_PARAM_SIZE,
	                            KERNEL);
	if(!total_size) {
		return 0;
	}
	/* In BPF all strings are ended with `\0` so here we overwrite the
	 * `\0` at the end of the `cgroup` name with `=`.
	 */
	push__previous_character(auxmap->data, &auxmap->payload_pos, '=');

	/* Read all pointers to the path components. */
	struct kernfs_node *kn;
	BPF_CORE_READ_INTO(&kn, task, cgroups, subsys[cgrp_sub_id], cgroup, kn);
	unsigned long cgroup_path_pointers[MAX_CGROUP_PATH_POINTERS] = {0};
	uint8_t path_components = 0;

	for(int k = 0; k < MAX_CGROUP_PATH_POINTERS; ++k) {
		if(!kn) {
			break;
		}
		path_components++;
		BPF_CORE_READ_INTO(&cgroup_path_pointers[k], kn, name);
		if(bpf_core_field_exists(kn->parent)) {
			BPF_CORE_READ_INTO(&kn, kn, parent);
		} else {
			struct kernfs_node___v6_15 *kn_v6_15 = (void *)kn;
			BPF_CORE_READ_INTO(&kn, kn_v6_15, __parent);
		}
	}

	/* Reconstruct the path in reverse, using previously collected pointers.
	 * The first component we face must be the root "/". Unfortunately,
	 * when we read the root component from `struct kernfs_node` we
	 * obtain only "\0" instead of "/\0" (NOTE: \0 is always present
	 * at the end of the string, reading with `bpf_probe_read_str()`).
	 *
	 * The rationale here is to replace the string terminator '\0'
	 * with the '/' for every path component, excluding the last.
	 *
	 * Starting from what we have already inserted ("cpuset="),
	 * we want to obtain as a final result:
	 *
	 *  cpuset=/path_part1/path_part2\0
	 *
	 * Without replacing with '/', we would obtain this:
	 *
	 *  cpuset=\0path_part1\0path_part2\0
	 *
	 * Replacing all '\0' with '/':
	 *
	 *  cpuset=/path_part1/path_part2/
	 *
	 * As a last step we want to replace the last `/` with
	 * again the string terminator `\0`, finally obtaining:
	 *
	 *  cpuset=/path_part1/path_part2\0
	 */

	/*
	 *  If kernfs node is still not NULL, it means last path component retrieved
	 *  (ie: the first one to be printed) was still not '\0' (ie: '/').
	 *  To avoid sending a cgroup that does not start with '/', manually add it.
	 *
	 *  Example:
	 *  /user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-2f17b2eb-994e-415d-bce0-44c1447d7cd2.scope
	 *  gets split as:
	 *  * vte-spawn-2f17b2eb-994e-415d-bce0-44c1447d7cd2.scope\0
	 *  * app-org.gnome.Terminal.slice\0
	 *  * app.slice\0
	 *  * user@1000.service\0
	 *  * user-1000.slice\0
	 *  * user.slice\0
	 * Without the below fix, we would send to userspace "user.slice/user-1000.slice/..." without
	 * leading '/'.
	 *
	 * Counter example with "5" components + the root:
	 * /user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice
	 * gets split as:
	 * * app-org.gnome.Terminal.slice\0
	 * * app.slice\0
	 * * user@1000.service\0
	 * * user-1000.slice\0
	 * * user.slice\0
	 * * \0
	 * In this case, we won't push the new character, instead we will push the correct string.
	 */
	if(kn) {
		push__new_character(auxmap->data, &auxmap->payload_pos, '/');
		total_size++;
	}
	for(int k = MAX_CGROUP_PATH_POINTERS - 1; k >= 0; --k) {
		if(cgroup_path_pointers[k]) {
			total_size += push__charbuf(auxmap->data,
			                            &auxmap->payload_pos,
			                            cgroup_path_pointers[k],
			                            MAX_PARAM_SIZE,
			                            KERNEL);
			push__previous_character(auxmap->data, &auxmap->payload_pos, '/');
		}
	}

	/* As a result of this for loop we can have three cases:
	 *
	 *  1. cpuset=/path_part1/path_part2/
	 *
	 *  2. cpuset=/ (please note: the '/' is correct but we miss the final '\0')
	 *
	 *  3. cpuset= (path_components=0)
	 *
	 * So according to the case we have to perform different actions:
	 *
	 *  1. cpuset=/path_part1/path_part2\0 (overwrite last '/' with '\0').
	 *
	 *  2. cpuset=/\0 (add the terminator char).
	 *
	 *  3. cpuset=\0 (add the terminator char)
	 *
	 * We can treat the `2` and the `3` in the same way, adding a char terminator at the end.
	 */
	if(path_components <= 1) {
		push__new_character(auxmap->data, &auxmap->payload_pos, '\0');
		total_size += 1;
	} else {
		push__previous_character(auxmap->data, &auxmap->payload_pos, '\0');
	}

	return total_size;
}

/**
 * @brief Store in the auxamp all the `cgroup` subsystems currently supported:
 * - cpuset_cgrp_id
 * - cpu_cgrp_id
 * - cpuacct_cgrp_id
 * - io_cgrp_id
 * - memory_cgrp_id
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param task pointer to the current task struct.
 */
static __always_inline void auxmap__store_cgroups_param(struct auxiliary_map *auxmap,
                                                        struct task_struct *task) {
	uint16_t total_croups_len = 0;
	if(bpf_core_enum_value_exists(enum cgroup_subsys_id, cpuset_cgrp_id)) {
		total_croups_len +=
		        store_cgroup_subsys(auxmap,
		                            task,
		                            bpf_core_enum_value(enum cgroup_subsys_id, cpuset_cgrp_id));
	}
	if(bpf_core_enum_value_exists(enum cgroup_subsys_id, cpu_cgrp_id)) {
		total_croups_len +=
		        store_cgroup_subsys(auxmap,
		                            task,
		                            bpf_core_enum_value(enum cgroup_subsys_id, cpu_cgrp_id));
	}
	if(bpf_core_enum_value_exists(enum cgroup_subsys_id, cpuacct_cgrp_id)) {
		total_croups_len +=
		        store_cgroup_subsys(auxmap,
		                            task,
		                            bpf_core_enum_value(enum cgroup_subsys_id, cpuacct_cgrp_id));
	}
	if(bpf_core_enum_value_exists(enum cgroup_subsys_id, io_cgrp_id)) {
		total_croups_len +=
		        store_cgroup_subsys(auxmap,
		                            task,
		                            bpf_core_enum_value(enum cgroup_subsys_id, io_cgrp_id));
	}
	if(bpf_core_enum_value_exists(enum cgroup_subsys_id, memory_cgrp_id)) {
		total_croups_len +=
		        store_cgroup_subsys(auxmap,
		                            task,
		                            bpf_core_enum_value(enum cgroup_subsys_id, memory_cgrp_id));
	}
	push__param_len(auxmap->data, &auxmap->lengths_pos, total_croups_len);
}

static __always_inline void auxmap__store_fdlist_param(struct auxiliary_map *auxmap,
                                                       unsigned long fds_pointer,
                                                       uint32_t nfds,
                                                       enum poll_events_direction dir) {
	/* In this helper we push data in this format:
	 *  - number of `fd + flags` pairs  -> (uint16_t)
	 *  - first pair (`fd + flags`)     -> (int64_t + int16_t)
	 *  - second pair (`fd + flags`)    -> (int64_t + int16_t)
	 *  - ...
	 *
	 * If `fds_pointer` is NULL we push just a pair's number equal to `0`
	 */

	/* We store all the struct's array in the second part of our auxmap
	 * like in `auxmap__store_sockaddr_param`. This is a scratch space.
	 */
	uint32_t structs_size = nfds * bpf_core_type_size(struct pollfd);
	if(bpf_probe_read_user((void *)&auxmap->data[MAX_PARAM_SIZE],
	                       SAFE_ACCESS(structs_size),
	                       (void *)fds_pointer)) {
		/* pair's number equal to `0` */
		auxmap__store_u16_param(auxmap, 0);
		return;
	}

	/* The pair's number is equal to `nfds` if it is `<=MAX_POLLFD` otherwise it is `MAX_POLLFD` */
	uint32_t num_pairs = nfds <= MAX_POLLFD ? nfds : MAX_POLLFD;
	push__u16(auxmap->data, &auxmap->payload_pos, num_pairs);

	/* Pointer to `pollfd` structs */
	const struct pollfd *fds = (const struct pollfd *)&auxmap->data[MAX_PARAM_SIZE];

	/* For every `pollfd` struct we try to push an `fd` (int64_t) + `flags` (int16_t) */
	for(int j = 0; j < MAX_POLLFD; j++) {
		if(j == nfds) {
			break;
		}

		/* Push `fd` on 64 bit */
		push__s64(auxmap->data, &auxmap->payload_pos, (int64_t)fds[j].fd);

		/* Push `flags` according to the direction */
		if(dir == REQUESTED_EVENTS) {
			push__s16(auxmap->data,
			          &auxmap->payload_pos,
			          (int16_t)poll_events_to_scap(fds[j].events));
		} else {
			push__s16(auxmap->data,
			          &auxmap->payload_pos,
			          (int16_t)poll_events_to_scap(fds[j].revents));
		}
	}
	/* The param size is: 16 bit for the number of pairs + size of the pairs */
	push__param_len(auxmap->data,
	                &auxmap->lengths_pos,
	                sizeof(uint16_t) + (num_pairs * (sizeof(int64_t) + sizeof(int16_t))));
}

typedef struct {
	bool only_port_range;
	ppm_event_code evt_type;
	long mmsg_index;         // Only used by sendmmsg/recvmmsg to pass the current message index
	unsigned long *mm_args;  // Only used by sendmmsg/recvmmsg to reduce stack size to avoid
	                         // verifier issues
} dynamic_snaplen_args;

static __always_inline void apply_dynamic_snaplen(struct pt_regs *regs,
                                                  uint16_t *snaplen,
                                                  const dynamic_snaplen_args *input_args) {
	if(!maps__get_do_dynamic_snaplen()) {
		return;
	}

	/* Please note that we can use this helper also for syscalls not related to the network.
	 * The advantage of using it is that we can handle also socketcalls!
	 * The syscalls involved in this logic are:
	 *  - read
	 *  - pread64
	 *  - readv
	 *  - preadv
	 *  - write
	 *  - pwrite64
	 *  - writev
	 *  - pwritev
	 *  - recvmsg
	 *  - sendmsg
	 *  - send
	 *  - recv
	 *  - recvfrom
	 *  - sendto
	 *
	 * Almost all syscalls involved have:
	 *  - `fd` as the first argument.
	 *  - `buf` as the second argument.
	 *  - `len` as the third argument.
	 * So extracting data is quite simple in this case.
	 *
	 * Some syscalls use `iovec` structs so their extraction would be quite complex,
	 * for this reason we apply only the port_range logic. The following syscalls fall
	 * in this category:
	 *  - readv
	 *  - preadv
	 *  - writev
	 *  - pwritev
	 *  - recvmsg
	 *  - sendmsg
	 */
	unsigned long args[5] = {0};
	struct sockaddr *sockaddr = NULL;
	union {
		struct compat_msghdr compat_mh;
		struct user_msghdr mh;
		struct compat_mmsghdr compat_mmh;
		struct mmsghdr mmh;
	} msg_mh = {};

	switch(input_args->evt_type) {
	case PPME_SOCKET_SENDTO_X:
	case PPME_SOCKET_RECVFROM_X:
		extract__network_args(args, 5, regs);
		sockaddr = (struct sockaddr *)args[4];
		break;

	case PPME_SOCKET_RECVMSG_X:
	case PPME_SOCKET_SENDMSG_X: {
		extract__network_args(args, 3, regs);
		if(bpf_in_ia32_syscall()) {
			if(likely(bpf_probe_read_user(&msg_mh.compat_mh,
			                              bpf_core_type_size(struct compat_msghdr),
			                              (void *)args[1]) == 0)) {
				sockaddr = (struct sockaddr *)(unsigned long)(msg_mh.compat_mh.msg_name);
			}
			// in any case we break the switch.
			break;
		}
		if(extract__msghdr(&msg_mh.mh, args[1]) == 0) {
			sockaddr = (struct sockaddr *)msg_mh.mh.msg_name;
		}
	} break;

	default:
		extract__network_args(args, 3, regs);
		break;
	}

	/* All the syscalls involved in this logic have the `fd` as first syscall argument */
	int32_t socket_fd = (int32_t)args[0];
	if(socket_fd < 0) {
		return;
	}

	struct file *file = extract__file_struct_from_fd(socket_fd);
	struct socket *socket = extract__socket_from_file(file);
	if(socket == NULL) {
		return;
	}
	struct sock *sk = BPF_CORE_READ(socket, sk);
	if(sk == NULL) {
		return;
	}

	uint16_t port_local = 0;
	uint16_t port_remote = 0;

	/* We perform some checks regarding ports only for these 2 families */
	uint16_t socket_family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if(socket_family == AF_INET || socket_family == AF_INET6) {
		struct inet_sock *inet = (struct inet_sock *)sk;
		BPF_CORE_READ_INTO(&port_local, inet, inet_sport);
		BPF_CORE_READ_INTO(&port_remote, sk, __sk_common.skc_dport);
		port_local = ntohs(port_local);
		port_remote = ntohs(port_remote);

		if(port_remote == 0 && sockaddr != NULL) {
			union {
				struct sockaddr_in sockaddr_in;
				struct sockaddr_in6 sockaddr_in6;
			} saddr_in = {};
			if(socket_family == AF_INET) {
				bpf_probe_read_user(&saddr_in.sockaddr_in,
				                    bpf_core_type_size(struct sockaddr_in),
				                    sockaddr);
				port_remote = ntohs(saddr_in.sockaddr_in.sin_port);
			} else {
				bpf_probe_read_user(&saddr_in.sockaddr_in6,
				                    bpf_core_type_size(struct sockaddr_in6),
				                    sockaddr);
				port_remote = ntohs(saddr_in.sockaddr_in6.sin6_port);
			}
		}
	}

	/* Port range specified by the user */
	uint16_t min_port = maps__get_fullcapture_port_range_start();
	uint16_t max_port = maps__get_fullcapture_port_range_end();

	if(max_port > 0 && ((port_local >= min_port && port_local <= max_port) ||
	                    (port_remote >= min_port && port_remote <= max_port))) {
		/* Max value since this is a port of interest */
		*snaplen = *snaplen > SNAPLEN_FULLCAPTURE_PORT ? *snaplen : SNAPLEN_FULLCAPTURE_PORT;
		return;
	} else if(port_remote == maps__get_statsd_port()) {
		/* Expanded snaplen for statsd port */
		*snaplen = *snaplen > SNAPLEN_EXTENDED ? *snaplen : SNAPLEN_EXTENDED;
		return;
	} else if(port_remote == PPM_PORT_DNS) {
		/* Expanded snaplen for DNS port */
		*snaplen = *snaplen > SNAPLEN_DNS_UDP ? *snaplen : SNAPLEN_DNS_UDP;
		return;
	}

	/* If we check only port range without reading syscall data we can stop here */
	if(input_args->only_port_range) {
		return;
	}

	/* Read first `DPI_LOOKAHEAD_SIZE` bytes from syscall data, so userspace data */
	char buf[DPI_LOOKAHEAD_SIZE] = {0};
	unsigned long data_ptr = args[1];
	uint32_t size = (uint32_t)args[2];

	if(bpf_probe_read_user((void *)&buf[0], DPI_LOOKAHEAD_SIZE, (void *)data_ptr) != 0) {
		return;
	}

	/* MYSQL */
	if((port_local == PPM_PORT_MYSQL || port_remote == PPM_PORT_MYSQL) && size >= 5) {
		if((buf[0] == 3 || buf[1] == 3 || buf[2] == 3 || buf[3] == 3 || buf[4] == 3) ||
		   (buf[2] == 0 && buf[3] == 0)) {
			*snaplen = *snaplen > SNAPLEN_EXTENDED ? *snaplen : SNAPLEN_EXTENDED;
		}
		return;
	}

	/* POSTGRES */
	if((port_local == PPM_PORT_POSTGRES || port_remote == PPM_PORT_POSTGRES) && size >= 7) {
		if((buf[0] == 'Q' && buf[1] == 0) ||              /* SimpleQuery command */
		   (buf[0] == 'P' && buf[1] == 0) ||              /* Prepare statement command */
		   (buf[4] == 0 && buf[5] == 3 && buf[6] == 0) || /* Startup command */
		   (buf[0] == 'E' && buf[1] == 0))                /* Error or execute command */
		{
			*snaplen = *snaplen > SNAPLEN_EXTENDED ? *snaplen : SNAPLEN_EXTENDED;
		}
		return;
	}

	/* MONGODB */
	int32_t m = *(int32_t *)(&buf[12]);
	if((port_local == PPM_PORT_MONGODB || port_remote == PPM_PORT_MONGODB) ||
	   (size >= 16 && (m == 1 || (m >= 2001 && m <= 2007)))) {
		*snaplen = *snaplen > SNAPLEN_EXTENDED ? *snaplen : SNAPLEN_EXTENDED;
		return;
	}

	/* HTTP */
	if(size >= 5) {
		uint32_t h = *(uint32_t *)(&buf[0]);
#ifdef __TARGET_ARCH_s390
		h = __builtin_bswap32(h);
#endif
		if(h == BPF_HTTP_GET || h == BPF_HTTP_POST || h == BPF_HTTP_PUT || h == BPF_HTTP_DELETE ||
		   h == BPF_HTTP_TRACE || h == BPF_HTTP_CONNECT || h == BPF_HTTP_OPTIONS ||
		   (h == BPF_HTTP_PREFIX && buf[4] == '/')) /* "HTTP/" */
		{
			*snaplen = *snaplen > SNAPLEN_EXTENDED ? *snaplen : SNAPLEN_EXTENDED;
		}
		return;
	}
}

/**
 * @brief Apply the dynamic snaplen logic only when it can actually change the outcome.
 *
 * `apply_dynamic_snaplen()` can only ever raise `*snaplen`: every assignment it performs is a
 * `max()` against one of the `SNAPLEN_*` constants, so the value never goes down (note the
 * constants are not necessarily above the configured snaplen - the `max()` is what makes the
 * logic monotonic, not their magnitude). Callers then clamp the result back down to the number
 * of bytes they are going to capture. So whenever that number already fits within the current
 * snaplen, the final value is that number no matter what the dynamic snaplen logic computes, and
 * the whole computation - a `fd -> file -> socket` walk plus a lookahead read of the user buffer
 * - is dead work.
 *
 * @param regs pointer to the struct where we find the syscall arguments
 * @param snaplen pointer to the current snaplen value (may be raised)
 * @param input_args see `apply_dynamic_snaplen()`
 * @param bytes_to_capture number of bytes the caller is going to capture, or a negative value when
 * the caller cannot know it upfront (in that case the logic is always applied)
 */
static __always_inline void apply_dynamic_snaplen_if_relevant(
        struct pt_regs *regs,
        uint16_t *snaplen,
        const dynamic_snaplen_args *input_args,
        int64_t bytes_to_capture) {
	if(bytes_to_capture >= 0 && bytes_to_capture <= (int64_t)*snaplen) {
		return;
	}
	apply_dynamic_snaplen(regs, snaplen, input_args);
}

/* __noinline wrappers for use inside bpf_loop() callbacks.
 *
 * Kernel 6.19 commit f597664 introduced aggressive SCC analysis for implicit
 * loops in bpf_loop() callbacks, causing the verifier to explore far more
 * states. Inlining large helpers into these callbacks exceeds the 1M verified
 * instruction limit. These __noinline wrappers are verified once as BPF
 * subprograms and reused at each call site, keeping the callback complexity
 * under the limit. Only bpf_loop() callbacks should use these; all other
 * callers should use the __always_inline originals directly.
 */
static __noinline void auxmap__store_socktuple_param_noinline(struct auxiliary_map *auxmap,
                                                              uint32_t socket_fd,
                                                              int direction,
                                                              struct sockaddr *usrsockaddr) {
	auxmap__store_socktuple_param(auxmap, socket_fd, direction, usrsockaddr);
}

static __noinline void auxmap__submit_event_noinline(struct auxiliary_map *auxmap) {
	auxmap__submit_event(auxmap);
}

static __noinline void auxmap__store_iovec_data_param_noinline(struct auxiliary_map *auxmap,
                                                               unsigned long iov_pointer,
                                                               unsigned long iov_cnt,
                                                               unsigned long len_to_read) {
	auxmap__store_iovec_data_param(auxmap, iov_pointer, iov_cnt, len_to_read);
}

/* Slim port-range-only variant of apply_dynamic_snaplen for sendmmsg/recvmmsg
 * bpf_loop callbacks. The full apply_dynamic_snaplen carries large locals
 * (msg_mh union, DPI buf, multi-event switch) whose stack allocation pushes
 * the 3-frame combined stack (program -> bpf_loop callback -> noinline callee)
 * over the 512-byte verifier limit. This version only contains the code paths
 * reachable when only_port_range is true, keeping the frame small enough.
 *
 * @param snaplen    pointer to the current snaplen value (may be increased)
 * @param socket_fd  the socket file descriptor (first syscall arg)
 * @param sockaddr   userspace sockaddr from the message header (may be NULL);
 *                   used as fallback for port_remote on unconnected sockets
 */
static __noinline void apply_dynamic_snaplen_port_range(uint16_t *snaplen,
                                                        int32_t socket_fd,
                                                        struct sockaddr *sockaddr) {
	if(!maps__get_do_dynamic_snaplen()) {
		return;
	}

	if(socket_fd < 0) {
		return;
	}

	struct file *file = extract__file_struct_from_fd(socket_fd);
	struct socket *socket = extract__socket_from_file(file);
	if(socket == NULL) {
		return;
	}
	struct sock *sk = BPF_CORE_READ(socket, sk);
	if(sk == NULL) {
		return;
	}

	uint16_t port_local = 0;
	uint16_t port_remote = 0;

	uint16_t socket_family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if(socket_family == AF_INET || socket_family == AF_INET6) {
		struct inet_sock *inet = (struct inet_sock *)sk;
		BPF_CORE_READ_INTO(&port_local, inet, inet_sport);
		BPF_CORE_READ_INTO(&port_remote, sk, __sk_common.skc_dport);
		port_local = ntohs(port_local);
		port_remote = ntohs(port_remote);

		/* For unconnected sockets (e.g. UDP sendto) skc_dport is 0;
		 * fall back to the per-message sockaddr (userspace).
		 */
		if(port_remote == 0 && sockaddr != NULL) {
			__be16 sa_port = 0;
			if(socket_family == AF_INET) {
				sa_port = BPF_CORE_READ_USER((struct sockaddr_in *)sockaddr, sin_port);
			} else {
				sa_port = BPF_CORE_READ_USER((struct sockaddr_in6 *)sockaddr, sin6_port);
			}
			port_remote = ntohs(sa_port);
		}
	}

	uint16_t min_port = maps__get_fullcapture_port_range_start();
	uint16_t max_port = maps__get_fullcapture_port_range_end();

	if(max_port > 0 && ((port_local >= min_port && port_local <= max_port) ||
	                    (port_remote >= min_port && port_remote <= max_port))) {
		*snaplen = *snaplen > SNAPLEN_FULLCAPTURE_PORT ? *snaplen : SNAPLEN_FULLCAPTURE_PORT;
		return;
	} else if(port_remote == maps__get_statsd_port()) {
		*snaplen = *snaplen > SNAPLEN_EXTENDED ? *snaplen : SNAPLEN_EXTENDED;
		return;
	} else if(port_remote == PPM_PORT_DNS) {
		*snaplen = *snaplen > SNAPLEN_DNS_UDP ? *snaplen : SNAPLEN_DNS_UDP;
		return;
	}
}

/**
 * @brief `apply_dynamic_snaplen_if_relevant()` for the port-range-only variant.
 *
 * Note the guard is kept here, at the caller side, rather than inside the `__noinline`
 * `apply_dynamic_snaplen_port_range()`: this way a skipped message avoids the BPF subprogram call
 * altogether. This matters for the sendmmsg/recvmmsg `bpf_loop()` callbacks, which would otherwise
 * repeat the `fd -> file -> socket` walk once per message in the batch.
 *
 * @param snaplen pointer to the current snaplen value (may be raised)
 * @param socket_fd the socket file descriptor (first syscall arg)
 * @param sockaddr userspace sockaddr from the message header (may be NULL)
 * @param bytes_to_capture number of bytes the caller is going to capture, or a negative value when
 * the caller cannot know it upfront (in that case the logic is always applied)
 */
static __always_inline void apply_dynamic_snaplen_port_range_if_relevant(uint16_t *snaplen,
                                                                         int32_t socket_fd,
                                                                         struct sockaddr *sockaddr,
                                                                         int64_t bytes_to_capture) {
	if(bytes_to_capture >= 0 && bytes_to_capture <= (int64_t)*snaplen) {
		return;
	}
	apply_dynamic_snaplen_port_range(snaplen, socket_fd, sockaddr);
}

/* We must always leave at least 4096 bytes free in our tmp scratch space
 * to please the verifier since we set the max component len to 4096 bytes.
 * The difference with the old probe is that here we don't have a dedicated map
 * for saving tmp strings, we need to use our auxmap.
 * We use the first 64 KB to write data, while we use the last 64 KB to save tmp buffers.
 * In this case we start from the end (128 KB) and we leave 8192 bytes to please the verifier.
 * 4096 bytes are enough but using 8192 simplify extreme cases in which tha path is exactly 4096
 * bytes.
 *
 *  64 KB (Used for data) 64 KB (Used to save tmp buffers)
 * |---------------------|---------------------|
 *                                         ^
 *                                         |
 *                              We start here and write backward
 *                              as we find components of the path.
 * 								We left 8192 bytes so we start at
 * 								(128*1024 - 8192)
 *
 * As a bitmask we use `SAFE_TMP_SCRATCH_ACCESS` (128*1024 - 8192 - 1).
 * Please note this is a little bit more complicated than usual because
 * this bitmask is not composed by all `1` (0x 0001 1101 1111 1111 1111)
 * but this is fine because we are sure that we will never write more than
 * 8192 bytes (max path len is 4096 as the MAX_COMPONENT_LEN).
 */
#define MAX_COMPONENT_LEN 4096
#define MAX_NUM_COMPONENTS 96
#define MAX_TMP_SCRATCH_LEN (AUXILIARY_MAP_SIZE - 8192)
#define SAFE_TMP_SCRATCH_ACCESS(x) (x) & (MAX_TMP_SCRATCH_LEN - 1)

/**
 * @brief Store in the auxamp the file path extracted from
 * the `struct path *`.
 *
 * Please note: Kernel 5.10 introduced a new bpf_helper called `bpf_d_path`
 * to extract a file path starting from a struct* file but it can be used only
 * with specific hooks:
 *
 * https://github.com/torvalds/linux/blob/e0dccc3b76fb35bb257b4118367a883073d7390e/kernel/trace/bpf_trace.c#L915-L929.
 *
 * So we need to do it by hand emulating its behavior.
 * This brings some limitations:
 * 1. the number of path components is limited to MAX_NUM_COMPONENTS
 * 2. we cannot use locks so we can face race conditions during the path reconstruction.
 * 3. reconstructed path could be slightly different from the one returned by `d_path`.
 *    See pseudo_filesystem prefixes or the " (deleted)" suffix.
 *
 * Take a look at the research that led to this implementation:
 * https://github.com/falcosecurity/libs/issues/1111
 *
 * @param auxmap pointer to the auxmap in which we are storing the param.
 * @param path pointer to the path struct from which we will extract the path name
 */
static __always_inline void auxmap__store_d_path_approx(struct auxiliary_map *auxmap,
                                                        struct path *path) {
	struct path f_path = {};
	bpf_core_read(&f_path, sizeof(struct path), path);
	struct dentry *dentry = f_path.dentry;
	struct vfsmount *vfsmnt = f_path.mnt;
	struct mount *mnt_p = container_of(vfsmnt, struct mount, mnt);
	struct mount *mnt_parent_p = BPF_CORE_READ(mnt_p, mnt_parent);
	struct dentry *mnt_root_p = BPF_CORE_READ(vfsmnt, mnt_root);

	/* This is the max length of the buffer in which we will write the full path. */
	uint32_t max_buf_len = MAX_TMP_SCRATCH_LEN;

	/* Populated inside the loop */
	struct dentry *d_parent = NULL;
	struct qstr d_name = {};
	uint32_t current_off = 0;
	int effective_name_len = 0;

/* We need the unroll here otherwise the verifier complains about back-edges */
#pragma unroll
	for(int i = 0; i < MAX_NUM_COMPONENTS; i++) {
		BPF_CORE_READ_INTO(&d_parent, dentry, d_parent);
		if(dentry == mnt_root_p || dentry == d_parent) {
			if(dentry != mnt_root_p) {
				/* We reached the root (dentry == d_parent)
				 * but not the mount root...there is something weird, stop here.
				 */
				break;
			}

			if(mnt_p != mnt_parent_p) {
				/* We reached root, but not global root - continue with mount point path */
				BPF_CORE_READ_INTO(&dentry, mnt_p, mnt_mountpoint);
				BPF_CORE_READ_INTO(&mnt_p, mnt_p, mnt_parent);
				BPF_CORE_READ_INTO(&mnt_parent_p, mnt_p, mnt_parent);
				vfsmnt = &mnt_p->mnt;
				BPF_CORE_READ_INTO(&mnt_root_p, vfsmnt, mnt_root);
				continue;
			}

			/* We have the full path, stop here */
			break;
		}

		/* Get the dentry name */
		bpf_core_read(&d_name, sizeof(struct qstr), &(dentry->d_name));

		/* +1 for the terminator that is not considered in d_name.len.
		 * Reserve space for the name trusting the len
		 * written in `qstr` struct
		 */
		current_off = max_buf_len - (d_name.len + 1);

		effective_name_len =
		        bpf_probe_read_kernel_str(&(auxmap->data[SAFE_TMP_SCRATCH_ACCESS(current_off)]),
		                                  MAX_COMPONENT_LEN,
		                                  (void *)d_name.name);

		if(effective_name_len <= 1) {
			/* If effective_name_len is 0 or 1 we have an error
			 * (path can't be null nor an empty string)
			 */
			break;
		}

		/* 1. `max_buf_len -= 1` point to the `\0` of the just written name.
		 * 2. We replace it with a `/`.
		 * 3. Then we set `max_buf_len` to the last written char.
		 */
		max_buf_len -= 1;
		auxmap->data[SAFE_TMP_SCRATCH_ACCESS(max_buf_len)] = '/';
		max_buf_len -= (effective_name_len - 1);

		dentry = d_parent;
	}

	if(max_buf_len == MAX_TMP_SCRATCH_LEN) {
		/* memfd files have no path in the filesystem so we never decremented the `max_buf_len` */
		bpf_core_read(&d_name, sizeof(struct qstr), &(dentry->d_name));
		auxmap__store_charbuf_param(auxmap, (unsigned long)d_name.name, MAX_COMPONENT_LEN, KERNEL);
		return;
	}

	/* Add leading slash */
	max_buf_len -= 1;
	auxmap->data[SAFE_TMP_SCRATCH_ACCESS(max_buf_len)] = '/';

	/* Null terminate the path string.
	 * Replace the first `/` we added in the loop with `\0`
	 */
	auxmap->data[SAFE_TMP_SCRATCH_ACCESS(MAX_TMP_SCRATCH_LEN - 1)] = '\0';

	auxmap__store_charbuf_param(auxmap,
	                            (unsigned long)(&(auxmap->data[max_buf_len])),
	                            MAX_COMPONENT_LEN,
	                            KERNEL);
}

/**
 * NOTE: the usage of this helper will cause the verifier to reject the program in case any of the
 * following conditions is not met:
 * - the kernel must support the `bpf_d_path()` eBPF helper
 * - the kernel must support calling `bpf_d_path()` eBPF helper from the calling program type since
 *   the helper introduction.
 * Valid program types:
 * - `iter/task`
 * - `iter/task_file`
 * Use the `auxmap__store_d_path_exact_sleepable()` sleepable variant in case of a sleepable
 * program that meets the aforementioned preconditions.
 *
 * @brief This helper stores a path as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param path pointer to the path to be stored.
 */
static __always_inline void auxmap__store_d_path_exact(struct auxiliary_map *auxmap,
                                                       struct path *path) {
	uint16_t written_bytes =
	        push__d_path(auxmap->data, &auxmap->payload_pos, path, MAX_COMPONENT_LEN);
	push__param_len(auxmap->data, &auxmap->lengths_pos, written_bytes);
}

/**
 * NOTE: the usage of this helper will cause the verifier to reject the program under the same
 * circumstances under which any program using `auxmap__store_d_path_exact()` is rejected.
 * Additionally, it must be called from sleepable programs and after entering an RCU critical
 * section, or the verifier will complain about the untrustedness of `path`.
 * Valid program types:
 * - `iter.s/task`
 * - `iter.s/task_file`
 *
 * @brief This helper stores a path as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param path pointer to the path to be stored.
 */
static __always_inline void auxmap__store_d_path_exact_sleepable(struct auxiliary_map *auxmap,
                                                                 struct path *path) {
	auxmap__store_d_path_exact(auxmap, path);
}

/**
 * NOTE: this helper is limited to programs whose type supports calling `bpf_d_path()` eBPF helper
 * since the helper introduction. It will call `auxmap__store_d_path_exact()` if the helper is
 * available, `auxmap__store_d_path_approx()` otherwise.
 * Valid program types:
 * - `iter/task`
 * - `iter/task_file`
 *
 * @brief This helper stores a path as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param path pointer to the path to be stored.
 */
static __always_inline void auxmap__store_d_path(struct auxiliary_map *auxmap, struct path *path) {
	if(!bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_d_path) ||
	   bpf_core_enum_value(enum bpf_func_id, BPF_FUNC_d_path) != BPF_FUNC_d_path) {
		auxmap__store_d_path_approx(auxmap, path);
		return;
	}
	auxmap__store_d_path_exact(auxmap, path);
}

/**
 * @brief This helper stores the file's path as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param file pointer to the file whose path must be stored.
 */
static __always_inline void auxmap__store_file_path(struct auxiliary_map *auxmap,
                                                    struct file *file) {
	if(file) {
		auxmap__store_d_path_approx(auxmap, &file->f_path);
	} else {
		auxmap__store_empty_param(auxmap);
	}
}

/**
 * @brief This helper stores the task's exe file path as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param task pointer to the task whose exe file path must be stored.
 */
static __always_inline void auxmap__store_task_exe_file_path(struct auxiliary_map *auxmap,
                                                             struct task_struct *task) {
	struct file *exe_file = extract__exe_file_from_task(task);
	auxmap__store_file_path(auxmap, exe_file);
}

/**
 * NOTE: the usage of this helper will cause the verifier to reject the program under the same
 * circumstances under which any program using `auxmap__store_d_path_exact_sleepable()` is rejected.
 * Additionally, if the kernel provides support for `bpf_rcu_read_{lock,unlock}()` kfuncs, the
 * kernel must support calling them from the calling program type since the kfuncs introduction.
 * Valid program types:
 * - `iter.s/task`
 * - `iter.s/task_file`
 * See `auxmap__store_task_exe_file_path()` for a version working on non-sleepable programs.
 *
 * @brief This helper stores the task's exe file path as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param task pointer to the task whose exe file path must be stored.
 */
static __always_inline void auxmap__store_task_exe_file_path_sleepable(struct auxiliary_map *auxmap,
                                                                       struct task_struct *task) {
	if(!bpf_rcu_read_lock) {
		auxmap__store_task_exe_file_path(auxmap, task);
		return;
	}

	// Access RCU critical section to avoid pointer being declassified to untrusted.
	bpf_rcu_read_lock();
	struct file *exe_file = extract__exe_file_from_task(task);
	if(exe_file) {
		auxmap__store_d_path_exact_sleepable(auxmap, &exe_file->f_path);
	} else {
		auxmap__store_empty_param(auxmap);
	}
	bpf_rcu_read_unlock();
}

/**
 * @brief This helper stores the task's cwd as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param task pointer to the task whose cwd must be stored.
 */
static __always_inline void auxmap__store_task_cwd(struct auxiliary_map *auxmap,
                                                   struct task_struct *task) {
	struct fs_struct *task_fs = READ_TASK_FIELD(task, fs);
	if(task_fs) {
		auxmap__store_d_path_approx(auxmap, &task_fs->pwd);
	} else {
		auxmap__store_empty_param(auxmap);
	}
}

/**
 * NOTE: the usage of this helper will cause the verifier to reject the program under the same
 * circumstances under which any program using `auxmap__store_d_path_exact_sleepable()` is rejected.
 * Additionally, if the kernel provides support for `bpf_rcu_read_{lock,unlock}()` kfuncs, the
 * kernel must support calling them from the calling program type since the kfuncs introduction.
 * Valid program types:
 * - `iter.s/task`
 * - `iter.s/task_file`
 * See `auxmap__store_task_cwd()` for a version working on non-sleepable programs.
 *
 * @brief This helper stores the task's cwd as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param task pointer to the task whose cwd must be stored.
 */
static __always_inline void auxmap__store_task_cwd_sleepable(struct auxiliary_map *auxmap,
                                                             struct task_struct *task) {
	if(!bpf_rcu_read_lock) {
		auxmap__store_task_cwd(auxmap, task);
		return;
	}

	// Access RCU critical section to avoid pointer being declassified to untrusted.
	bpf_rcu_read_lock();
	struct fs_struct *task_fs = READ_TASK_FIELD(task, fs);
	if(task_fs) {
		auxmap__store_d_path_exact_sleepable(auxmap, &task_fs->pwd);
	} else {
		auxmap__store_empty_param(auxmap);
	}
	bpf_rcu_read_unlock();
}

/**
 * @brief This helper stores the task's root folder as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param task pointer to the task whose root folder must be stored.
 */
static __always_inline void auxmap__store_task_root(struct auxiliary_map *auxmap,
                                                    struct task_struct *task) {
	struct fs_struct *task_fs = READ_TASK_FIELD(task, fs);
	if(task_fs) {
		auxmap__store_d_path_approx(auxmap, &task_fs->root);
	} else {
		auxmap__store_empty_param(auxmap);
	}
}

/**
 * NOTE: the usage of this helper will cause the verifier to reject the program under the same
 * circumstances under which any program using `auxmap__store_d_path_exact_sleepable()` is rejected.
 * Additionally, if the kernel provides support for `bpf_rcu_read_{lock,unlock}()` kfuncs, the
 * kernel must support calling them from the calling program type since the kfuncs introduction.
 * Valid program types:
 * - `iter.s/task`
 * - `iter.s/task_file`
 * See `auxmap__store_task_root()` for a version working on non-sleepable programs.
 *
 * @brief This helper stores the task's root folder as a charbuf into the auxmap.
 *
 * @param auxmap pointer to the auxmap in which we are storing the path.
 * @param task pointer to the task whose root folder must be stored.
 */
static __always_inline void auxmap__store_task_root_sleepable(struct auxiliary_map *auxmap,
                                                              struct task_struct *task) {
	if(!bpf_rcu_read_lock) {
		auxmap__store_task_root(auxmap, task);
		return;
	}

	// Access RCU critical section to avoid pointer being declassified to untrusted.
	bpf_rcu_read_lock();
	struct fs_struct *task_fs = READ_TASK_FIELD(task, fs);
	if(task_fs) {
		auxmap__store_d_path_exact_sleepable(auxmap, &task_fs->root);
	} else {
		auxmap__store_empty_param(auxmap);
	}
	bpf_rcu_read_unlock();
}
