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
int BPF_PROG(read_x, struct pt_regs *regs, long ret) {
	struct auxiliary_map *auxmap = auxmap__get();
	if(!auxmap) {
		return 0;
	}

	auxmap__preload_event_header(auxmap, PPME_SYSCALL_READ_X);

	/*=============================== COLLECT PARAMETERS  ===========================*/

	bool is_ia32 = extract__is_ia32_syscall_args();

	/* Parameter 1: res (type: PT_ERRNO) */
	auxmap__store_s64_param(auxmap, ret);

	/* Parameter 2: data (type: PT_BYTEBUF) */
	if(ret > 0) {
		/* We read the minimum between `snaplen` and what we really
		 * have in the buffer.
		 */
		dynamic_snaplen_args snaplen_args = {
		        .only_port_range = false,
		        .evt_type = PPME_SYSCALL_READ_X,
		};
		uint16_t snaplen = maps__get_snaplen();
		apply_dynamic_snaplen_if_relevant(regs, &snaplen, &snaplen_args, ret);
		if(snaplen > ret) {
			snaplen = ret;
		}

		unsigned long data_pointer = extract__syscall_argument_direct(regs, 1, is_ia32);
		auxmap__store_bytebuf_param(auxmap, data_pointer, snaplen, USER);
	} else {
		auxmap__store_empty_param(auxmap);
	}

	/* Parameter 3: fd (type: PT_FD) */
	int32_t fd = (int32_t)extract__syscall_argument_direct(regs, 0, is_ia32);
	auxmap__store_s64_param(auxmap, (int64_t)fd);

	/* Parameter 4: size (type: PT_UINT32) */
	uint32_t size = (uint32_t)extract__syscall_argument_direct(regs, 2, is_ia32);
	auxmap__store_u32_param(auxmap, size);

	/*=============================== COLLECT PARAMETERS  ===========================*/

	auxmap__finalize_event_header(auxmap);

	auxmap__submit_event(auxmap);

	return 0;
}

/*=============================== EXIT EVENT ===========================*/
