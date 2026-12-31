// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Copyright (C) 2023 The Falco Authors.
 *
 * This file is dual licensed under either the MIT or GPL 2. See MIT.txt
 * or GPL2.txt for full copies of the license.
 */

#pragma once

#include <helpers/base/common.h>
#include <driver/modern_bpf/shared_definitions/struct_definitions.h>
#include <driver/ppm_events_public.h>

/////////////////////////////////////////
// KERNEL SYSCALL CATEGORY DROP COUNTERS
/////////////////////////////////////////

static __always_inline void compute_event_types_stats(uint16_t event_type,
                                                      struct counter_map *counter) {
	if(!counter) {
		return;
	}
	switch(event_type) {
	// enter
	case PPME_SYSCALL_OPEN_E:
	case PPME_SYSCALL_CREAT_E:
	case PPME_SYSCALL_OPENAT_2_E:
	case PPME_SYSCALL_OPENAT2_E:
		counter->n_drops_buffer_open_enter++;
		break;
	case PPME_SOCKET_CONNECT_E:
		counter->n_drops_buffer_connect_enter++;
		break;
	case PPME_PROCEXIT_1_E:
		counter->n_drops_buffer_proc_exit++;
		break;
	// exit
	case PPME_SYSCALL_OPEN_X:
	case PPME_SYSCALL_CREAT_X:
	case PPME_SYSCALL_OPENAT_2_X:
	case PPME_SYSCALL_OPENAT2_X:
	case PPME_SYSCALL_OPEN_BY_HANDLE_AT_X:
		counter->n_drops_buffer_open_exit++;
		break;
	case PPME_SYSCALL_DUP_X:
	case PPME_SYSCALL_CHMOD_X:
	case PPME_SYSCALL_FCHMOD_X:
	case PPME_SYSCALL_FCHMODAT_X:
	case PPME_SYSCALL_FCHMODAT2_X:
	case PPME_SYSCALL_CHOWN_X:
	case PPME_SYSCALL_LCHOWN_X:
	case PPME_SYSCALL_FCHOWN_X:
	case PPME_SYSCALL_FCHOWNAT_X:
	case PPME_SYSCALL_LINK_2_X:
	case PPME_SYSCALL_LINKAT_2_X:
	case PPME_SYSCALL_MKDIR_2_X:
	case PPME_SYSCALL_MKDIRAT_X:
	case PPME_SYSCALL_MOUNT_X:
	case PPME_SYSCALL_UMOUNT_1_X:
	case PPME_SYSCALL_UMOUNT2_X:
	case PPME_SYSCALL_RENAME_X:
	case PPME_SYSCALL_RENAMEAT_X:
	case PPME_SYSCALL_RENAMEAT2_X:
	case PPME_SYSCALL_RMDIR_2_X:
	case PPME_SYSCALL_SYMLINK_X:
	case PPME_SYSCALL_SYMLINKAT_X:
	case PPME_SYSCALL_UNLINK_2_X:
	case PPME_SYSCALL_UNLINKAT_2_X:
		counter->n_drops_buffer_dir_file_exit++;
		break;
	case PPME_SYSCALL_CLONE_20_X:
	case PPME_SYSCALL_CLONE3_X:
	case PPME_SYSCALL_FORK_20_X:
	case PPME_SYSCALL_VFORK_20_X:
		counter->n_drops_buffer_clone_fork_exit++;
		break;
	case PPME_SYSCALL_EXECVE_19_X:
	case PPME_SYSCALL_EXECVEAT_X:
		counter->n_drops_buffer_execve_exit++;
		break;
	case PPME_SOCKET_CONNECT_X:
		counter->n_drops_buffer_connect_exit++;
		break;
	case PPME_SYSCALL_BPF_2_X:
	case PPME_SYSCALL_SETPGID_X:
	case PPME_SYSCALL_PTRACE_X:
	case PPME_SYSCALL_SECCOMP_X:
	case PPME_SYSCALL_SETNS_X:
	case PPME_SYSCALL_SETRESGID_X:
	case PPME_SYSCALL_SETRESUID_X:
	case PPME_SYSCALL_SETSID_X:
	case PPME_SYSCALL_UNSHARE_X:
	case PPME_SYSCALL_CAPSET_X:
	case PPME_SYSCALL_KEYCTL_X:
		counter->n_drops_buffer_other_interest_exit++;
		break;
	case PPME_SYSCALL_CLOSE_X:
		counter->n_drops_buffer_close_exit++;
		break;
	default:
		break;
	}
}

#ifdef BPF_ITERATOR_SUPPORT

static __always_inline void account_iter_event_processed(const uint16_t event_type,
                                                         struct iter_counters *counters) {
	if(!counters) {
		return;
	}
	switch(event_type) {
	case PPME_ITER_TASK_E:
		counters->n_evts_task++;
		break;
	case PPME_ITER_TASK_FILE_PIPE_E:
		counters->n_evts_task_file_pipe++;
		break;
	case PPME_ITER_TASK_FILE_MEMFD_E:
		counters->n_evts_task_file_memfd++;
		break;
	case PPME_ITER_TASK_FILE_REGULAR_E:
		counters->n_evts_task_file_regular++;
		break;
	case PPME_ITER_TASK_FILE_DIRECTORY_E:
		counters->n_evts_task_file_directory++;
		break;
	case PPME_ITER_TASK_FILE_SOCKET_INET_E:
		counters->n_evts_task_file_socket_inet++;
		break;
	case PPME_ITER_TASK_FILE_SOCKET_INET6_E:
		counters->n_evts_task_file_socket_inet6++;
		break;
	case PPME_ITER_TASK_FILE_SOCKET_UNIX_E:
		counters->n_evts_task_file_socket_unix++;
		break;
	case PPME_ITER_TASK_FILE_SOCKET_NETLINK_E:
		counters->n_evts_task_file_socket_netlink++;
		break;
	case PPME_ITER_TASK_FILE_ANON_INODE_E:
		counters->n_evts_task_file_anon_inode++;
		break;
	default:
		break;
	}
}

static __always_inline void account_iter_event_drop(const uint16_t event_type,
                                                    struct iter_counters *counters) {
	if(!counters) {
		return;
	}
	switch(event_type) {
	case PPME_ITER_TASK_E:
		counters->n_drops_task++;
		break;
	case PPME_ITER_TASK_FILE_PIPE_E:
		counters->n_drops_task_file_pipe++;
		break;
	case PPME_ITER_TASK_FILE_MEMFD_E:
		counters->n_drops_task_file_memfd++;
		break;
	case PPME_ITER_TASK_FILE_REGULAR_E:
		counters->n_drops_task_file_regular++;
		break;
	case PPME_ITER_TASK_FILE_DIRECTORY_E:
		counters->n_drops_task_file_directory++;
		break;
	case PPME_ITER_TASK_FILE_SOCKET_INET_E:
		counters->n_drops_task_file_socket_inet++;
		break;
	case PPME_ITER_TASK_FILE_SOCKET_INET6_E:
		counters->n_drops_task_file_socket_inet6++;
		break;
	case PPME_ITER_TASK_FILE_SOCKET_UNIX_E:
		counters->n_drops_task_file_socket_unix++;
		break;
	case PPME_ITER_TASK_FILE_SOCKET_NETLINK_E:
		counters->n_drops_task_file_socket_netlink++;
		break;
	case PPME_ITER_TASK_FILE_ANON_INODE_E:
		counters->n_drops_task_file_anon_inode++;
		break;
	default:
		break;
	}
}

#endif /* BPF_ITERATOR_SUPPORT */
