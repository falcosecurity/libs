// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Copyright (C) 2023 The Falco Authors.
 *
 * This file is dual licensed under either the MIT or GPL 2. See MIT.txt
 * or GPL2.txt for full copies of the license.
 */

#include <helpers/interfaces/fixed_size_event.h>

static __always_inline bool check_fcntl_dropping(struct pt_regs *regs, bool is_ia32) {
	int cmd = (int32_t)extract__syscall_argument_direct(regs, 1, is_ia32);
	if(cmd != F_DUPFD && cmd != F_DUPFD_CLOEXEC && cmd != F_SETFD) {
		return true;
	}
	return false;
}

/*=============================== EXIT EVENT ===========================*/

SEC("tp_btf/sys_exit")
int BPF_PROG(fcntl_x, struct pt_regs *regs, long ret) {
	bool is_ia32 = extract__is_ia32_syscall_args();
	if(maps__get_dropping_mode() && check_fcntl_dropping(regs, is_ia32)) {
		return 0;
	}

	struct ringbuf_struct ringbuf;
	if(!ringbuf__reserve_space(&ringbuf, FCNTL_X_SIZE, PPME_SYSCALL_FCNTL_X)) {
		return 0;
	}

	ringbuf__store_event_header(&ringbuf);

	/*=============================== COLLECT PARAMETERS  ===========================*/

	/* Parameter 1: res (type: PT_FD)*/
	ringbuf__store_s64(&ringbuf, ret);

	/* Parameter 2: fd (type: PT_FD) */
	int32_t fd = (int32_t)extract__syscall_argument_direct(regs, 0, is_ia32);
	ringbuf__store_s64(&ringbuf, (int64_t)fd);

	/* Parameter 3: cmd (type: PT_ENUMFLAGS8) */
	int cmd = (int32_t)extract__syscall_argument_direct(regs, 1, is_ia32);
	ringbuf__store_u8(&ringbuf, fcntl_cmd_to_scap(cmd));

	/* Parameter 4: arg (type: PT_UINT64) */
	uint64_t arg = (uint64_t)extract__syscall_argument_direct(regs, 2, is_ia32);
	ringbuf__store_u64(&ringbuf, arg);

	/*=============================== COLLECT PARAMETERS  ===========================*/

	ringbuf__submit_event(&ringbuf);

	return 0;
}

/*=============================== EXIT EVENT ===========================*/
