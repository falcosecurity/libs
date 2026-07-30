// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Copyright (C) 2023 The Falco Authors.
 *
 * This file is dual licensed under either the MIT or GPL 2. See MIT.txt
 * or GPL2.txt for full copies of the license.
 */

#include <helpers/interfaces/fixed_size_event.h>
#include <helpers/interfaces/variable_size_event.h>

/*=============================== EXIT EVENT ===========================*/

SEC("tp_btf/sys_exit")
int BPF_PROG(pwritev_x, struct pt_regs *regs, long ret) {
	struct auxiliary_map *auxmap = auxmap__get();
	if(!auxmap) {
		return 0;
	}

	auxmap__preload_event_header(auxmap, PPME_SYSCALL_PWRITEV_X);
	bool is_ia32 = extract__is_ia32_syscall_args();

	/*=============================== COLLECT PARAMETERS  ===========================*/

	/* Parameter 1: res (type: PT_ERRNO) */
	auxmap__store_s64_param(auxmap, ret);

	/* In case of failure `bytes_to_read` could be also lower than `snaplen`
	 * but we will discover it directly into `auxmap__store_iovec_data_param`
	 * otherwise we need to extract it now and it has a cost. Here we check just
	 * the return value if the syscall is successful.
	 */
	dynamic_snaplen_args snaplen_args = {
	        .only_port_range = true,
	        .evt_type = PPME_SYSCALL_PWRITEV_X,
	};
	uint16_t snaplen = maps__get_snaplen();
	/* When `ret <= 0` the snaplen is not clamped below, so the dynamic snaplen logic
	 * can still change what we capture: pass -1 to always apply it in that case. */
	apply_dynamic_snaplen_if_relevant(regs, &snaplen, &snaplen_args, ret > 0 ? ret : -1);
	if(ret > 0 && snaplen > ret) {
		snaplen = ret;
	}

	unsigned long iov_pointer = extract__syscall_argument_direct(regs, 1, is_ia32);
	unsigned long iov_cnt = extract__syscall_argument_direct(regs, 2, is_ia32);

	/* Parameter 2: data (type: PT_BYTEBUF) */
	auxmap__store_iovec_data_param(auxmap, iov_pointer, iov_cnt, snaplen);

	/* Parameter 3: fd (type: PT_FD) */
	int64_t fd = (int64_t)(int32_t)extract__syscall_argument_direct(regs, 0, is_ia32);
	auxmap__store_s64_param(auxmap, fd);

	/* Parameter 4: size (type: PT_UINT32) */
	auxmap__store_iovec_size_param(auxmap, iov_pointer, iov_cnt);

	/* Parameter 5: pos (type: PT_UINT64) */
	uint64_t pos = (uint64_t)extract__syscall_argument_direct(regs, 3, is_ia32);
	auxmap__store_u64_param(auxmap, pos);

	/*=============================== COLLECT PARAMETERS  ===========================*/

	auxmap__finalize_event_header(auxmap);

	auxmap__submit_event(auxmap);

	return 0;
}

/*=============================== EXIT EVENT ===========================*/
