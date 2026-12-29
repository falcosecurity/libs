// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2023 The Falco Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

*/

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/param.h>
#include <dirent.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>

#include <libscap/linux/unixid.h>
#include <libscap/scap.h>
#include <libscap/scap-int.h>
#include <libscap/linux/scap_cgroup.h>
#include <libscap/linux/scap_linux_int.h>
#include <libscap/linux/scap_linux_platform.h>
#include <libscap/strerror.h>
#include <libscap/clock_helpers.h>
#include <libscap/debug_log_helpers.h>
#include <libscap/linux/read_helpers.h>
#include <libscap/linux/str_helpers.h>
#include <libscap/scap_likely.h>

// Check that the provided string literal prefixes the line.
// note: use this only with a string literal.
#define BEGIN_WITH_LITERAL(line_start, line_len, str_literal) \
	(((line_len) >= sizeof(str_literal) - 1) &&               \
	 (memcmp(line_start, str_literal, sizeof(str_literal) - 1) == 0))

static void parse_procfs_proc_pid_status_tgid_line(const char* const line,
                                                   struct scap_threadinfo* tinfo) {
	uint64_t tgid;
	if(str_parse_u64(line, sizeof("Tgid:") - 1, 10, &tgid)) {
		tinfo->pid = tgid;
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_uid_line(const char* const line,
                                                  struct scap_threadinfo* tinfo) {
	uint64_t ruid, euid;
	if(str_parse_two_u64(line, sizeof("Uid:") - 1, 10, &ruid, &euid) == 2) {
		tinfo->uid = (uint32_t)euid;  // Just save euid.
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_gid_line(const char* const line,
                                                  struct scap_threadinfo* tinfo) {
	uint64_t rgid, egid;
	if(str_parse_two_u64(line, sizeof("Gid:") - 1, 10, &rgid, &egid) == 2) {
		tinfo->gid = (uint32_t)egid;  // Just save egid.
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_cap_inh_line(const char* const line,
                                                      struct scap_threadinfo* tinfo) {
	uint64_t cap_inheritable;
	if(str_parse_u64(line, sizeof("CapInh:") - 1, 16, &cap_inheritable)) {
		tinfo->cap_inheritable = cap_inheritable;
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_cap_prm_line(const char* const line,
                                                      struct scap_threadinfo* tinfo) {
	uint64_t cap_permitted;
	if(str_parse_u64(line, sizeof("CapPrm:") - 1, 16, &cap_permitted)) {
		tinfo->cap_permitted = cap_permitted;
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_cap_eff_line(const char* const line,
                                                      struct scap_threadinfo* tinfo) {
	uint64_t cap_effective;
	if(str_parse_u64(line, sizeof("CapEff:") - 1, 16, &cap_effective)) {
		tinfo->cap_effective = cap_effective;
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_ppid_line(const char* const line,
                                                   struct scap_threadinfo* tinfo) {
	uint64_t ptid;
	if(str_parse_u64(line, sizeof("PPid:") - 1, 10, &ptid)) {
		tinfo->ptid = (uint32_t)ptid;
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_vmsize_line(const char* const line,
                                                     struct scap_threadinfo* tinfo) {
	uint64_t vmsize_kb;
	if(str_parse_u64(line, sizeof("VmSize:") - 1, 10, &vmsize_kb)) {
		tinfo->vmsize_kb = (uint32_t)vmsize_kb;
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_vmrss_line(const char* const line,
                                                    struct scap_threadinfo* tinfo) {
	uint64_t vmrss_kb;
	if(str_parse_u64(line, sizeof("VmRSS:") - 1, 10, &vmrss_kb)) {
		tinfo->vmrss_kb = (uint32_t)vmrss_kb;
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_vmswap_line(const char* const line,
                                                     struct scap_threadinfo* tinfo) {
	uint64_t vmswap_kb;
	if(str_parse_u64(line, sizeof("VmSwap:") - 1, 10, &vmswap_kb)) {
		tinfo->vmswap_kb = (uint32_t)vmswap_kb;
	} else {
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_nspid_line(const char* const line,
                                                    struct scap_threadinfo* tinfo) {
	// note: this logic doesn't work with multiple nested PID namespaces, but I'm not sure if we
	// support them.
	uint64_t unused, vtid;
	const int found = str_parse_two_u64(line, sizeof("NSpid:") - 1, 10, &unused, &vtid);
	if(found == 2) {
		tinfo->vtid = vtid;  // Found nested ID.
	} else if(found == 1) {
		tinfo->vtid = tinfo->tid;  // Host process case.
	} else {
		tinfo->vtid = tinfo->tid;  // Malformed.
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_nstgid_line(const char* const line,
                                                     struct scap_threadinfo* tinfo) {
	// note: this logic doesn't work with multiple nested PID namespaces, but I'm not sure if we
	// support them.
	uint64_t unused, vpid;
	const int found = str_parse_two_u64(line, sizeof("NStgid:") - 1, 10, &unused, &vpid);
	if(found == 2) {
		tinfo->vpid = vpid;  // Found nested ID.
	} else if(found == 1) {
		tinfo->vpid = tinfo->pid;  // Host process case.
	} else {
		tinfo->vpid = tinfo->pid;  // Malformed.
		ASSERT(false);
	}
}

static void parse_procfs_proc_pid_status_nspgid_line(const char* const line,
                                                     struct scap_threadinfo* tinfo) {
	// note: this logic doesn't work with multiple nested PID namespaces, but I'm not sure if we
	// support them.
	uint64_t pgid, vpgid;
	// note: do nothing if the process is in root PID namespace (i.e.: `found` is 1).
	const int found = str_parse_two_u64(line, sizeof("NSpgid:") - 1, 10, &pgid, &vpgid);
	if(found == 2) {
		tinfo->pgid = pgid;
		tinfo->vpgid = vpgid;
	} else if(found == 0) {
		ASSERT(false);
	}
}

#define EXPECTED_PIDINFO_NFOUND 7
#define EXPECTED_CAPS_NFOUND 3
#define EXPECTED_VM_NFOUND 3

struct parse_procfs_proc_pid_status_counters {
	uint32_t pidinfo_nfound;
	uint32_t caps_nfound;
	uint32_t vm_nfound;
};

// Parse a single line in /proc/pid/status. Line must be a NUL-terminated (even empty) string (in
// other words, line must contain at least 1 character).
static void parse_procfs_proc_pid_status_line(
        const char* const line,
        const size_t line_len,
        struct scap_threadinfo* tinfo,
        struct parse_procfs_proc_pid_status_counters* counters) {
	const char first_char = *line;
	// note: the following switch case logic helps to avoid much of the comparisons in two ways:
	// - if the first letter doesn't match any of the case, all other comparisons are skipped
	// - if the first letter matches, only few comparisons are performed.
	switch(first_char) {
	case 'T':
		if(MEMCMP_LITERAL(line, line_len, "Tgid:")) {
			counters->pidinfo_nfound++;
			parse_procfs_proc_pid_status_tgid_line(line, tinfo);
		}
		break;
	case 'U':
		if(MEMCMP_LITERAL(line, line_len, "Uid:")) {
			counters->pidinfo_nfound++;
			parse_procfs_proc_pid_status_uid_line(line, tinfo);
		}
		break;
	case 'G':
		if(MEMCMP_LITERAL(line, line_len, "Gid:")) {
			counters->pidinfo_nfound++;
			parse_procfs_proc_pid_status_gid_line(line, tinfo);
		}
		break;
	case 'C':
		if(MEMCMP_LITERAL(line, line_len, "CapInh:")) {
			counters->caps_nfound++;
			parse_procfs_proc_pid_status_cap_inh_line(line, tinfo);
		} else if(MEMCMP_LITERAL(line, line_len, "CapPrm:")) {
			counters->caps_nfound++;
			parse_procfs_proc_pid_status_cap_prm_line(line, tinfo);
		} else if(MEMCMP_LITERAL(line, line_len, "CapEff:")) {
			counters->caps_nfound++;
			parse_procfs_proc_pid_status_cap_eff_line(line, tinfo);
		}
		break;
	case 'P':
		if(MEMCMP_LITERAL(line, line_len, "PPid:")) {
			counters->pidinfo_nfound++;
			parse_procfs_proc_pid_status_ppid_line(line, tinfo);
		}
		break;
	case 'V':
		if(MEMCMP_LITERAL(line, line_len, "VmSize:")) {
			counters->vm_nfound++;
			parse_procfs_proc_pid_status_vmsize_line(line, tinfo);
		} else if(MEMCMP_LITERAL(line, line_len, "VmRSS:")) {
			counters->vm_nfound++;
			parse_procfs_proc_pid_status_vmrss_line(line, tinfo);
		} else if(MEMCMP_LITERAL(line, line_len, "VmSwap:")) {
			counters->vm_nfound++;
			parse_procfs_proc_pid_status_vmswap_line(line, tinfo);
		}
		break;
	case 'N':
		if(MEMCMP_LITERAL(line, line_len, "NSpid:")) {
			counters->pidinfo_nfound++;
			parse_procfs_proc_pid_status_nspid_line(line, tinfo);
		} else if(MEMCMP_LITERAL(line, line_len, "NSpgid:")) {
			counters->pidinfo_nfound++;
			parse_procfs_proc_pid_status_nspgid_line(line, tinfo);
		} else if(MEMCMP_LITERAL(line, line_len, "NStgid:")) {
			counters->pidinfo_nfound++;
			parse_procfs_proc_pid_status_nstgid_line(line, tinfo);
		}
		break;
	default:
		break;
	}
}

static int32_t parse_procfs_proc_pid_status_impl(const int fd,
                                                 const char* const filename,
                                                 struct scap_threadinfo* tinfo,
                                                 char* error) {
	char buff[4096];
	// `bytes_in_buff` accounts for the total amount of data currently present in `buff`.
	size_t bytes_in_buff = 0;
	struct parse_procfs_proc_pid_status_counters counters = {0, 0, 0};
	while(1) {
		const ssize_t read_bytes = read(fd, buff + bytes_in_buff, sizeof(buff) - bytes_in_buff);
		if(read_bytes < 0) {
			if(errno == EINTR) {  // Re-attempt upon signal.
				continue;
			}
			return scap_errprintf(error, errno, "can't read status file %s", filename);
		}
		if(read_bytes == 0) {  // EOF
			// We must fetch all pidinfo information.
			ASSERT(counters.pidinfo_nfound == EXPECTED_PIDINFO_NFOUND);
			// Capability info may not be found, but it's all or nothing.
			ASSERT(counters.caps_nfound == 0 || counters.caps_nfound == EXPECTED_CAPS_NFOUND);
			// VM info may not be found, but it's all or nothing.
			ASSERT(counters.vm_nfound == 0 || counters.vm_nfound == EXPECTED_VM_NFOUND);
			return SCAP_SUCCESS;
		}
		bytes_in_buff += read_bytes;

		// Calculate the buffer valid data range, consisting of all read data up to the last '\n'
		// (i.e. excluding the trailing truncated new line, if present).
		// note: if we cannot find any '\n', we set `buff_valid_len` to 0 and see later if we can
		// recover a complete line with a shift logic and a subsequent read.
		// optimization: search for '\n' only in the new read data, because we are sure any old data
		// doesn't contain it.
		const char* const new_data_start = buff + bytes_in_buff - read_bytes;
		const char* const last_newline = memrchr(new_data_start, '\n', read_bytes);
		const size_t buff_valid_len = last_newline ? last_newline - buff + 1 : 0;

		const char* line_start = buff;
		const char* buff_valid_end = buff + buff_valid_len;

		// note: if `buff_valid_len` is 0, this loop doesn't run.
		while(line_start < buff_valid_end) {
			char* const line_end = memchr(line_start, '\n', buff_valid_end - line_start);
			if(!line_end) {
				// bug: if we enter the loop, the range [line_start, buff_valid_end] contains '\n',
				// so it's impossible to end up here.
				ASSERT(false);
				return scap_errprintf(
				        error,
				        0,
				        "bug found while parsing status file %s: unexpected line with no newline",
				        filename);
			}

			const size_t line_len = line_end - line_start;

			// Replace '\n' with '\0' to make string-related API work.
			// note: the original '\n' is restored at the end of the iteration.
			*line_end = '\0';

			parse_procfs_proc_pid_status_line(line_start, line_len, tinfo, &counters);

			// Restore the original '\n' character.
			*line_end = '\n';

			// Skip remaining logic if we gathered all needed information.
			if(counters.pidinfo_nfound == EXPECTED_PIDINFO_NFOUND &&
			   counters.caps_nfound == EXPECTED_CAPS_NFOUND &&
			   counters.vm_nfound == EXPECTED_VM_NFOUND) {
				return SCAP_SUCCESS;
			}

			line_start = line_end + 1;
		}

		// Apply shifting logic to move the truncated trailing line (if any) at the beginning of the
		// buffer.
		// note: this remove from the buffer any processed data, that is data in the range
		// [buff, buff+buff_valid_len]).
		// note: the shift is not applied if we haven't processed any data in this iteration.
		const size_t buff_unprocessed_data_len = bytes_in_buff - buff_valid_len;
		if(buff_unprocessed_data_len > 0 && buff_valid_len > 0) {
			memmove(buff, buff + buff_valid_len, buff_unprocessed_data_len);
		}
		// Now the buffer contains only unprocessed data.
		bytes_in_buff = buff_unprocessed_data_len;
		if(bytes_in_buff == sizeof(buff)) {
			// It is almost impossible we filled the entire buffer with something not containing any
			// '\n' character. We don't have much to do here: just returning.
			ASSERT(false);
			return SCAP_SUCCESS;
		}
	}
	// This is unreachable!
	ASSERT(false);
	return scap_errprintf(
	        error,
	        0,
	        "bug found while parsing status file %s: control should never reach any statement "
	        "after the outer while loop in parse_procfs_proc_pid_status_impl()!",
	        filename);
}

static int32_t parse_procfs_proc_pid_status(const char* const procfs_proc_dir,
                                            struct scap_threadinfo* tinfo,
                                            char* error) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%sstatus", procfs_proc_dir);
	const int fd = open(filename, O_RDONLY, 0);
	if(fd == -1) {
		return scap_errprintf(error, errno, "can't open status file %s", filename);
	}

	const int32_t res = parse_procfs_proc_pid_status_impl(fd, filename, tinfo, error);
	close(fd);
	return res;
}

static int32_t parse_procfs_proc_pid_stat_impl(const int fd,
                                               const char* const filename,
                                               struct scap_threadinfo* tinfo,
                                               char* error) {
	char buffer[4096];
	const ssize_t read_bytes = read_exact(fd, buffer, sizeof(buffer) - 1);
	if(read_bytes <= 0) {
		return scap_errprintf(error, errno, "can't read stat file %s", filename);
	}
	buffer[read_bytes] = '\0';

	// The process name is enclosed in parentheses, i.e: "(<proc_name>)". Parse only the content
	// after the closing parenthesis. The "+= 2" skip the parenthesis and the space after it.
	const char* content_to_parse = strrchr(buffer, ')');
	if(content_to_parse == NULL) {
		ASSERT(false);
		return scap_errprintf(error, 0, "can't find closing parenthesis in stat file %s", filename);
	}
	content_to_parse += 2;

	int64_t pgid;
	int64_t sid;
	uint32_t tty;
	uint64_t pfminor;
	uint64_t pfmajor;

	if(sscanf(content_to_parse,
	          "%*s %*d %" PRId64 " %" PRId64 " %" PRIu32 " %*d %*d %" PRIu64 " %*d %" PRIu64,
	          &pgid,     // 3. PGID
	          &sid,      // 4. SID
	          &tty,      // 5. TTY
	          &pfminor,  // 8. MinFlt
	          &pfmajor   // 10. MajFlt
	          ) != 5) {
		ASSERT(false);
		return scap_errprintf(error, 0, "can't read expected fields from stat file %s", filename);
	}

	// Set pgid only if it is not already set (this typically happens because we couldn't extract it
	// from /proc/[pid]/status.
	if(tinfo->pgid == -1) {
		tinfo->pgid = pgid;
	}
	tinfo->sid = (uint64_t)sid;
	tinfo->tty = tty;
	tinfo->pfminor = pfminor;
	tinfo->pfmajor = pfmajor;
	return SCAP_SUCCESS;
}

static int32_t parse_procfs_proc_pid_stat(const char* const procfs_proc_dir,
                                          struct scap_threadinfo* tinfo,
                                          char* error) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%sstat", procfs_proc_dir);
	const int fd = open(filename, O_RDONLY, 0);
	if(fd == -1) {
		return scap_errprintf(error, errno, "can't open stat file %s", filename);
	}

	const int32_t res = parse_procfs_proc_pid_stat_impl(fd, filename, tinfo, error);
	close(fd);
	return res;
}

int32_t scap_proc_fill_info_from_stats(char* error,
                                       const char* procdirname,
                                       struct scap_threadinfo* tinfo) {
	tinfo->uid = (uint32_t)-1;
	tinfo->ptid = (uint32_t)-1LL;
	tinfo->sid = 0;
	tinfo->vpgid = 0;
	tinfo->pgid = -1;
	tinfo->vmsize_kb = 0;
	tinfo->vmrss_kb = 0;
	tinfo->vmswap_kb = 0;
	tinfo->pfmajor = 0;
	tinfo->pfminor = 0;
	tinfo->filtered_out = 0;
	tinfo->tty = 0;

	const int32_t res = parse_procfs_proc_pid_status(procdirname, tinfo, error);
	if(res != SCAP_SUCCESS) {
		return res;
	}

	return parse_procfs_proc_pid_stat(procdirname, tinfo, error);
}

//
// use prlimit to extract the RLIMIT_NOFILE for the tid. On systems where prlimit
// is not supported, just return -1
//
static int32_t scap_proc_fill_flimit(uint64_t tid, struct scap_threadinfo* tinfo)
#ifdef SYS_prlimit64
{
	struct rlimit rl;

#ifdef __NR_prlimit64
	if(syscall(SYS_prlimit64, tid, RLIMIT_NOFILE, NULL, &rl) == 0) {
		tinfo->fdlimit = rl.rlim_cur;
		return SCAP_SUCCESS;
	}
#endif

	tinfo->fdlimit = -1;
	return SCAP_SUCCESS;
}
#else
{
	tinfo->fdlimit = -1;
	return SCAP_SUCCESS;
}
#endif

int32_t scap_proc_fill_pidns_start_ts(char* error,
                                      struct scap_threadinfo* tinfo,
                                      const char* procdirname) {
	char proc_cmdline_pidns[SCAP_MAX_PATH_SIZE];
	struct stat targetstat = {0};

	// Note: with this implementation, the "container start time" for host
	// processes will not be equal to the boot time but to the time when the
	// host init started.
	snprintf(proc_cmdline_pidns, sizeof(proc_cmdline_pidns), "%sroot/proc/1/cmdline", procdirname);
	if(stat(proc_cmdline_pidns, &targetstat) == 0) {
		tinfo->pidns_init_start_ts =
		        targetstat.st_ctim.tv_sec * SECOND_TO_NS + targetstat.st_ctim.tv_nsec;
		return SCAP_SUCCESS;
	} else {
		tinfo->pidns_init_start_ts = 0;
		return SCAP_FAILURE;
	}
}

static int32_t scap_get_vtid(struct scap_linux_platform* platform, uint64_t tid, int64_t* vtid) {
	if(platform->m_linux_vtable && platform->m_linux_vtable->get_vtid) {
		return platform->m_linux_vtable->get_vtid(platform->m_engine, tid, vtid);
	}

	ASSERT(false);
	return SCAP_FAILURE;
}

static int32_t scap_get_vpid(struct scap_linux_platform* platform, int64_t pid, int64_t* vpid) {
	if(platform->m_linux_vtable && platform->m_linux_vtable->get_vpid) {
		return platform->m_linux_vtable->get_vpid(platform->m_engine, pid, vpid);
	}

	ASSERT(false);
	return SCAP_FAILURE;
}

int32_t parse_procfs_proc_pid_loginuid(const char* const procfs_proc_dir,
                                       struct scap_threadinfo* tinfo,
                                       char* error) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%sloginuid", procfs_proc_dir);
	const int fd = open(filename, O_RDONLY, 0);
	if(fd == -1) {
		// If Linux kernel is built with CONFIG_AUDIT=n, loginuid management (and associated /proc
		// file) is not implemented. Record default loginuid value of invalid uid in this case.
		tinfo->loginuid = UINT32_MAX;
		return SCAP_SUCCESS;
	}

	// Use a 32-bytes buffer as loginuid is a 32-bit number (max 10 digits).
	char buff[32];
	const ssize_t read_bytes = read_exact(fd, buff, sizeof(buff) - 1);
	close(fd);
	if(read_bytes <= 0) {
		return scap_errprintf(error, errno, "can't read loginuid file %s", filename);
	}
	buff[read_bytes] = '\0';

	uint64_t loginuid;
	if(!str_parse_u64(buff, 0, 10, &loginuid)) {
		ASSERT(false);
		return scap_errprintf(error, 0, "can't parse loginuid in loginuid file %s", filename);
	}

	// note: loginuid could be unset (-1), but this conversion still works in that case.
	tinfo->loginuid = (uint32_t)loginuid;
	return SCAP_SUCCESS;
}

int32_t scap_proc_fill_exe_ino_ctime_mtime(char* error,
                                           struct scap_threadinfo* tinfo,
                                           const char* procdirname,
                                           const char* exetarget) {
	struct stat targetstat = {0};

	// extract ino field from executable path if it exists
	if(stat(exetarget, &targetstat) == 0) {
		tinfo->exe_ino = targetstat.st_ino;
		tinfo->exe_ino_ctime =
		        targetstat.st_ctim.tv_sec * SECOND_TO_NS + targetstat.st_ctim.tv_nsec;
		tinfo->exe_ino_mtime =
		        targetstat.st_mtim.tv_sec * SECOND_TO_NS + targetstat.st_mtim.tv_nsec;
	}

	return SCAP_SUCCESS;
}

int32_t scap_proc_fill_exe_writable(char* error,
                                    struct scap_threadinfo* tinfo,
                                    uint32_t uid,
                                    uint32_t gid,
                                    const char* procdirname,
                                    const char* exetarget) {
	char proc_exe_path[SCAP_MAX_PATH_SIZE];
	struct stat targetstat;

	snprintf(proc_exe_path, sizeof(proc_exe_path), "%sroot%s", procdirname, exetarget);

	// if the file doesn't exist we can't determine if it was writable, assume false
	if(stat(proc_exe_path, &targetstat) < 0) {
		return SCAP_SUCCESS;
	}

	// if you're the user owning the file you can chmod, so you can effectively write to it
	if(targetstat.st_uid == uid) {
		tinfo->exe_writable = true;
		return SCAP_SUCCESS;
	}

	uid_t orig_uid = geteuid();
	uid_t orig_gid = getegid();

	//
	// In order to check whether the current user can access the file we need to temporarily
	// set the effective uid and gid of our thread to the target ones and then check access,
	// but keep in mind that:
	//  - seteuid()/setegid() libc functions change the euid/egid of the whole process, not just
	//    the current thread
	//  - setfsuid()/setfsgid() operate on threads but cannot be paired with access(),
	//    so we would need to open() the file, but opening executable files in use may result
	//    in "text file busy" errors
	//
	// Therefore we need to directly call the appropriate setresuid syscall that operate on threads,
	// implemented in the thread_seteuid() and thread_setegid() functions.
	//

	if(thread_seteuid(uid) >= 0 && thread_setegid(gid) >= 0) {
		if(faccessat(0, proc_exe_path, W_OK, AT_EACCESS) == 0) {
			tinfo->exe_writable = true;
		}
	}

	int ret;
	if((ret = thread_seteuid(orig_uid)) < 0) {
		return scap_errprintf(error,
		                      -ret,
		                      "Could not restore original euid from %d to %d",
		                      uid,
		                      orig_uid);
	}

	if((ret = thread_setegid(orig_gid)) < 0) {
		return scap_errprintf(error,
		                      -ret,
		                      "Could not restore original egid from %d to %d",
		                      gid,
		                      orig_gid);
	}

	return SCAP_SUCCESS;
}

// This is taken from kernel source tree:
// https://elixir.bootlin.com/linux/v6.18.4/source/include/linux/sched.h#L3
#define TASK_COMM_LEN 16

// Read /proc/<pid>/comm into `buff`. `buff_len` must be greater than 0.
// note: the comm file content can be up to `TASK_COMM_LEN` bytes long (15 valid characters + '\n').
static int32_t read_procfs_proc_pid_comm(const char* const procfs_proc_dir,
                                         char* const buff,
                                         const size_t buff_len,
                                         char* const error) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%scomm", procfs_proc_dir);
	const int fd = open(filename, O_RDONLY, 0);
	if(fd == -1) {
		return scap_errprintf(error, errno, "can't open comm file %s", filename);
	}

	ASSERT(buff_len >= TASK_COMM_LEN);
	const ssize_t read_bytes = read_exact(fd, buff, buff_len);
	if(read_bytes > 0) {
		buff[read_bytes - 1] = '\0';  // Replace trailing '\n', if present.
	} else {
		buff[0] = '\0';
	}
	close(fd);
	return SCAP_SUCCESS;
}

// Read /proc/<pid>/environ into `buff`. `buff_len` must be greater than 0.
// path. Return the amount of data read into `read_len`.
static int32_t read_procfs_proc_pid_environ(const char* const procfs_proc_dir,
                                            char* const buff,
                                            const size_t buff_len,
                                            uint16_t* read_len,
                                            char* const error) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%senviron", procfs_proc_dir);
	const int fd = open(filename, O_RDONLY, 0);
	if(fd == -1) {
		// If the process is running in a container, the user may not have the
		// necessary permissions to read the content of the environ file unless
		// the DAC_READ_SEARCH capability is available. In this case, the kernel
		// returns EACCES when trying to open the file. Instead of failing the
		// entire information retrieval process, we return an empty environment
		// variable list and continue with the rest of the information retrieval.
		if(errno == EACCES) {
			buff[0] = '\0';
			*read_len = 0;
			return SCAP_SUCCESS;
		}
		return scap_errprintf(error, errno, "can't open environ file %s", filename);
	}

	ASSERT(buff_len >= SCAP_MAX_ENV_SIZE);
	const ssize_t read_bytes = read_exact(fd, buff, buff_len);
	if(read_bytes > 0) {
		buff[read_bytes - 1] = '\0';  // Replace trailing '\0'.
		*read_len = (uint16_t)read_bytes;
	} else {
		buff[0] = '\0';
		*read_len = 0;
	}
	close(fd);
	return SCAP_SUCCESS;
}

// Read /proc/<pid>/cmdline into `buff`. `buff_len` must be greater than 0.
// path. Return the amount of data read into `read_len`.
static int32_t read_procfs_proc_pid_cmdline(const char* const procfs_proc_dir,
                                            char* const buff,
                                            const size_t buff_len,
                                            size_t* read_len,
                                            char* const error) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%scmdline", procfs_proc_dir);
	const int fd = open(filename, O_RDONLY, 0);
	if(fd == -1) {
		return scap_errprintf(error, errno, "can't open cmdline file %s", filename);
	}

	ASSERT(buff_len >= SCAP_MAX_ARGS_SIZE);
	const ssize_t read_bytes = read_exact(fd, buff, buff_len);
	if(read_bytes > 0) {
		buff[read_bytes - 1] = '\0';  // Replace trailing '\0'.
		*read_len = read_bytes;
	} else {
		buff[0] = '\0';
		*read_len = 0;
	}
	close(fd);
	return SCAP_SUCCESS;
}

// Set `tinfo->exe`, `tinfo->args` and `tinfo->args_len` fields by leveraging information extracted
// from `cmdline_buff`. `cmdline_buff` must be NUL-terminated.
static void set_tinfo_exe_and_args_from_cmdline(struct scap_threadinfo* tinfo,
                                                const char* const cmdline_buff,
                                                const uint16_t cmdline_buff_len) {
	if(cmdline_buff_len == 0) {
		tinfo->args_len = 0;
		tinfo->args[0] = 0;
		tinfo->exe[0] = 0;
		return;
	}

	// We always count also the terminator so `+1`.
	// note: this could be exactly `cmdline_buff_len`.
	snprintf(tinfo->exe, sizeof(tinfo->exe), "%s", cmdline_buff);

	// note: if `exe_len` is `cmdline_buff_len`, tinfo->args_len is set to 0.
	const size_t exe_len = strlen(cmdline_buff) + 1;
	tinfo->args_len = cmdline_buff_len - (uint16_t)exe_len;
	ASSERT(tinfo->args_len <= sizeof(tinfo->args));
	if(tinfo->args_len > 0) {
		memcpy(tinfo->args, cmdline_buff + exe_len, tinfo->args_len);
		tinfo->args[tinfo->args_len - 1] = 0;
	} else {
		tinfo->args_len = 0;
		tinfo->args[0] = 0;
	}
}

// Read /proc/<pid>/cwd into `buff`. `buff_len` must be greater than 1.
static int32_t read_procfs_proc_pid_cwd(const char* const procfs_proc_dir,
                                        char* const buff,
                                        const size_t buff_len,
                                        char* const error) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%scwd", procfs_proc_dir);
	const ssize_t read_bytes = readlink(filename, buff, buff_len - 1);
	if(read_bytes <= 0) {
		return scap_errprintf(error, errno, "readlink failed on %s", filename);
	}
	buff[read_bytes] = '\0';
	return SCAP_SUCCESS;
}

// Read /proc/<pid>/root into `buff`. `buff_len` must be greater than 1.
static int32_t read_procfs_proc_pid_root(const char* const procfs_proc_dir,
                                         char* const buff,
                                         const size_t buff_len,
                                         char* const error) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%sroot", procfs_proc_dir);
	const ssize_t read_bytes = readlink(filename, buff, buff_len - 1);
	if(read_bytes <= 0) {
		return scap_errprintf(error, errno, "readlink failed on %s", filename);
	}
	buff[read_bytes] = '\0';
	return SCAP_SUCCESS;
}

// Creates callbacks for linux vtable's `fetch_*` APIs.
static struct scap_fetch_callbacks linux_vtable_fetch_callbacks(
        const struct scap_proclist* proclist) {
	const struct scap_fetch_callbacks callbacks = {
	        .proc_entry_cb = proclist->m_callbacks.m_proc_entry_cb,
	        .ctx = proclist->m_callbacks.m_callback_context};
	return callbacks;
}

// Wrapper making calls to linux vtable's `.fetch_thread()` API ergonomic.
static int32_t linux_vtable_fetch_thread(const struct scap_linux_platform* linux_platform,
                                         const struct scap_proclist* proclist,
                                         const int64_t tid,
                                         scap_threadinfo* tinfo_storage,
                                         char* error) {
	if(!linux_platform->m_linux_vtable || !linux_platform->m_linux_vtable->fetch_thread) {
		return SCAP_NOT_SUPPORTED;
	}

	const struct scap_fetch_callbacks callbacks = linux_vtable_fetch_callbacks(proclist);
	return linux_platform->m_linux_vtable->fetch_thread(linux_platform->m_engine,
	                                                    &callbacks,
	                                                    tid,
	                                                    tinfo_storage,
	                                                    error);
}

// Wrapper making calls to linux vtable's `.fetch_threads()` API ergonomic.
static int32_t linux_vtable_fetch_threads(const struct scap_linux_platform* linux_platform,
                                          const struct scap_proclist* proclist,
                                          char* error) {
	if(!linux_platform->m_linux_vtable || !linux_platform->m_linux_vtable->fetch_threads) {
		return SCAP_NOT_SUPPORTED;
	}

	const struct scap_fetch_callbacks callbacks = linux_vtable_fetch_callbacks(proclist);
	return linux_platform->m_linux_vtable->fetch_threads(linux_platform->m_engine,
	                                                     &callbacks,
	                                                     error);
}

// Wrapper making calls to linux vtable's `.fetch_proc_file()` API ergonomic.
static int32_t linux_vtable_fetch_proc_file(const struct scap_linux_platform* linux_platform,
                                            const struct scap_proclist* proclist,
                                            const uint32_t pid,
                                            const uint32_t fd,
                                            char* error) {
	if(!linux_platform->m_linux_vtable || !linux_platform->m_linux_vtable->fetch_proc_file) {
		return SCAP_NOT_SUPPORTED;
	}

	const struct scap_fetch_callbacks callbacks = linux_vtable_fetch_callbacks(proclist);
	return linux_platform->m_linux_vtable->fetch_proc_file(linux_platform->m_engine,
	                                                       &callbacks,
	                                                       pid,
	                                                       fd,
	                                                       error);
}

// Wrapper making calls to linux vtable's `.fetch_proc_files()` API ergonomic.
static int32_t linux_vtable_fetch_proc_files(const struct scap_linux_platform* linux_platform,
                                             const struct scap_proclist* proclist,
                                             const scap_threadinfo* tinfo,
                                             const bool must_fetch_sockets,
                                             uint64_t* num_files_fetched,
                                             char* error) {
	if(!linux_platform->m_linux_vtable || !linux_platform->m_linux_vtable->fetch_proc_files) {
		return SCAP_NOT_SUPPORTED;
	}

	const struct scap_fetch_callbacks callbacks = linux_vtable_fetch_callbacks(proclist);
	return linux_platform->m_linux_vtable->fetch_proc_files(linux_platform->m_engine,
	                                                        &callbacks,
	                                                        tinfo->pid,
	                                                        must_fetch_sockets,
	                                                        num_files_fetched,
	                                                        error);
}

// Wrapper making calls to linux vtable's `.fetch_procs_files()` API ergonomic.
static int32_t linux_vtable_fetch_procs_files(const struct scap_linux_platform* linux_platform,
                                              const struct scap_proclist* proclist,
                                              char* error) {
	if(!linux_platform->m_linux_vtable || !linux_platform->m_linux_vtable->fetch_procs_files) {
		return SCAP_NOT_SUPPORTED;
	}

	const struct scap_fetch_callbacks callbacks = linux_vtable_fetch_callbacks(proclist);
	return linux_platform->m_linux_vtable->fetch_procs_files(linux_platform->m_engine,
	                                                         &callbacks,
	                                                         error);
}

static bool is_xid_filename(const char* str);

// The state letter in `<procfs_task_dir>stat`, or 0 if it cannot be read.
static char read_procfs_task_state(const char* const procfs_task_dir) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%sstat", procfs_task_dir);
	const int fd = open(filename, O_RDONLY, 0);
	if(fd == -1) {
		return 0;
	}
	char buff[512];
	const ssize_t read_bytes = read(fd, buff, sizeof(buff) - 1);
	close(fd);
	if(read_bytes <= 0) {
		return 0;
	}
	buff[read_bytes] = '\0';
	// The comm can contain ')', so the state follows the last one.
	const char* const comm_end = strrchr(buff, ')');
	return (comm_end != NULL && comm_end[1] == ' ') ? comm_end[2] : 0;
}

// A leader that exited is a zombie until its last thread exits. It has no mm, fs or files any
// more, but its threads still have them. If `procfs_proc_dir` is such a leader, write the
// directory of its first live thread to `live_dir`.
static bool find_live_thread_of_zombie_leader(const char* const procfs_proc_dir,
                                              const uint32_t tid,
                                              char* const live_dir,
                                              const size_t live_dir_len,
                                              uint32_t* const live_tid) {
	if(read_procfs_task_state(procfs_proc_dir) != 'Z') {
		return false;
	}

	char task_dir[SCAP_MAX_PATH_SIZE];
	snprintf(task_dir, sizeof(task_dir), "%stask", procfs_proc_dir);
	DIR* const dir = opendir(task_dir);
	if(dir == NULL) {
		return false;
	}

	bool found = false;
	const struct dirent* entry;
	while(!found && (entry = readdir(dir)) != NULL) {
		if(!is_xid_filename(entry->d_name) || (uint32_t)atoi(entry->d_name) == tid) {
			continue;
		}
		snprintf(live_dir, live_dir_len, "%s/%s/", task_dir, entry->d_name);
		const char state = read_procfs_task_state(live_dir);
		found = state != 0 && state != 'Z';
		if(found && live_tid != NULL) {
			*live_tid = (uint32_t)atoi(entry->d_name);
		}
	}
	closedir(dir);
	return found;
}

// Reads `<procfs_proc_dir>cmdline` and the `<procfs_proc_dir>exe` link. `*target_res` is the
// result of readlink(); `target_name` is not NUL-terminated.
static int32_t read_procfs_proc_pid_cmdline_and_exe(const char* const procfs_proc_dir,
                                                    char* const cmdline_buff,
                                                    size_t* const cmdline_len,
                                                    char* const target_name,
                                                    ssize_t* const target_res,
                                                    char* const error) {
	const int32_t res = read_procfs_proc_pid_cmdline(procfs_proc_dir,
	                                                 cmdline_buff,
	                                                 SCAP_MAX_ARGS_SIZE,
	                                                 cmdline_len,
	                                                 error);
	if(res == SCAP_FAILURE) {
		return res;
	}
	ASSERT(*cmdline_len <= SCAP_MAX_ARGS_SIZE);

	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%sexe", procfs_proc_dir);
	*target_res = readlink(filename, target_name, SCAP_MAX_PATH_SIZE - 1);
	return SCAP_SUCCESS;
}

// KCMP_FILES of enum kcmp_type in linux/kcmp.h, which not every build has.
#define SCAP_KCMP_FILES 2

// kcmp() takes pids of our pid namespace, and the scan reads pids from the procfs under the host
// root. They are the same pids if that procfs shows our pid as ours.
static bool scanned_pids_are_ours(void) {
	char path[SCAP_MAX_PATH_SIZE];
	snprintf(path, sizeof(path), "%s/proc/self", scap_get_host_root());
	char link[32];
	const ssize_t len = readlink(path, link, sizeof(link) - 1);
	if(len <= 0) {
		return false;
	}
	link[len] = '\0';
	char* end;
	const unsigned long pid = strtoul(link, &end, 10);
	return *end == '\0' && pid == (unsigned long)getpid();
}

// The task whose files the threads of `pid` share: the leader, or its first live thread if the
// leader exited. The full scan learns it from the leader instead; this costs a file read.
static uint64_t files_reference_tid(const uint64_t pid) {
	char leader_dir[SCAP_MAX_PATH_SIZE];
	snprintf(leader_dir, sizeof(leader_dir), "%s/proc/%" PRIu64 "/", scap_get_host_root(), pid);
	char live_dir[SCAP_MAX_PATH_SIZE];
	uint32_t live_tid;
	if(find_live_thread_of_zombie_leader(leader_dir,
	                                     (uint32_t)pid,
	                                     live_dir,
	                                     sizeof(live_dir),
	                                     &live_tid)) {
		return live_tid;
	}
	return pid;
}

// Whether the thread `tid` shares the files of the task `ref_tid`. If kcmp() fails, assume that it
// does, as the threads of a process normally do.
static bool thread_shares_files(struct scap_linux_platform* linux_platform,
                                const uint64_t ref_tid,
                                const uint64_t tid) {
#ifdef SYS_kcmp
	if(linux_platform->m_kcmp_usable == 0) {
		linux_platform->m_kcmp_usable = scanned_pids_are_ours() ? 1 : -1;
	}
	if(linux_platform->m_kcmp_usable < 0) {
		return true;
	}
	// syscall() returns -1 and sets errno on failure.
	const long res = syscall(SYS_kcmp, (pid_t)ref_tid, (pid_t)tid, SCAP_KCMP_FILES, 0, 0);
	if(res < 0) {
		const int err = errno;
		if(!linux_platform->m_kcmp_error_logged) {
			linux_platform->m_kcmp_error_logged = true;
			scap_log(linux_platform,
			         FALCOSECURITY_LOG_SEV_WARNING,
			         "kcmp() failed (%s), so the /proc scan assumes that the threads of a process "
			         "share its fds",
			         strerror(err));
		}
		return true;
	}
	return res == 0;
#else
	return true;
#endif
}

//
// Add a process to the list by parsing its entry under /proc
//
static int32_t scap_proc_add_from_proc(struct scap_linux_platform* linux_platform,
                                       struct scap_proclist* proclist,
                                       uint32_t tid,
                                       char* procdirname,
                                       struct scap_ns_socket_list** sockets_by_ns,
                                       struct scap_file_devs* devs,
                                       uint64_t* num_fds_ret,
                                       uint64_t* const files_ref_tid,
                                       char* error) {
	char dir_name[SCAP_MAX_PATH_SIZE];
	snprintf(dir_name, sizeof(dir_name), "%s/%u/", procdirname, tid);

	// Gather the command line and the executable full path.
	char cmdline_buff[SCAP_MAX_ARGS_SIZE];
	size_t cmdline_len = 0;
	char target_name[SCAP_MAX_PATH_SIZE];
	ssize_t target_res;
	int32_t res = read_procfs_proc_pid_cmdline_and_exe(dir_name,
	                                                   cmdline_buff,
	                                                   &cmdline_len,
	                                                   target_name,
	                                                   &target_res,
	                                                   error);
	if(res == SCAP_FAILURE) {
		return res;
	}

	// What needs the mm, the fs or the files of the process is read from this directory: the
	// directory of the task, or of a live thread if the leader exited. A leader that exited has
	// neither a cmdline nor an exe link, so only then is it worth checking.
	char live_dir[SCAP_MAX_PATH_SIZE];
	char* data_dir = dir_name;
	uint32_t live_tid = 0;
	if(cmdline_len == 0 && target_res <= 0 &&
	   find_live_thread_of_zombie_leader(dir_name, tid, live_dir, sizeof(live_dir), &live_tid)) {
		data_dir = live_dir;
		res = read_procfs_proc_pid_cmdline_and_exe(data_dir,
		                                           cmdline_buff,
		                                           &cmdline_len,
		                                           target_name,
		                                           &target_res,
		                                           error);
		if(res == SCAP_FAILURE) {
			return res;
		}
	}

	// Here we have a logic determining if we accept the current process. It leverages information
	// gathered while reading the command line and the executable full path.
	if(cmdline_len == 0) {
		// This could be a kernel thread, a zombie, or a weird user process. We want to accept weird
		// user processes, and to disambiguate them from the other categories we also check the
		// result of gathering the executable full path.
		if(target_res <= 0) {
			return scap_errprintf(error, 0, "skipped kernel/zombie thread (no cmdline, no exe)");
		}
		target_name[target_res] = '\0';
	} else {
		// This is a valid process, and we want to accept it even if we couldn't retrieve the
		// executable full path.
		if(target_res <= 0) {
			target_name[0] = '\0';
		} else {
			target_name[target_res] = '\0';
		}
	}

	struct scap_threadinfo tinfo = {};
	memset(&tinfo, 0, sizeof(scap_threadinfo));

	tinfo.tid = tid;
	tinfo.fdlist = NULL;

	// Set exepath.
	snprintf(tinfo.exepath, sizeof(tinfo.exepath), "%s", target_name);

	// Gather and set the command name.
	res = read_procfs_proc_pid_comm(dir_name, tinfo.comm, sizeof(tinfo.comm), error);
	if(res == SCAP_FAILURE) {
		return res;
	}

	// Set exe and args from command line.
	set_tinfo_exe_and_args_from_cmdline(&tinfo, cmdline_buff, (uint16_t)cmdline_len);

	// Gather and set the environment.
	res = read_procfs_proc_pid_environ(data_dir,
	                                   tinfo.env,
	                                   sizeof(tinfo.env),
	                                   &tinfo.env_len,
	                                   error);
	if(res == SCAP_FAILURE) {
		return res;
	}

	//
	// set the current working directory of the process
	//
	res = read_procfs_proc_pid_cwd(data_dir, tinfo.cwd, sizeof(tinfo.cwd), error);
	if(res == SCAP_FAILURE) {
		return res;
	}

	//
	// extract the user id and ppid from /proc/pid/status
	//
	if(SCAP_FAILURE ==
	   scap_proc_fill_info_from_stats(linux_platform->m_lasterr, dir_name, &tinfo)) {
		return scap_errprintf(error,
		                      0,
		                      "can't fill uid and pid for %s (%s)",
		                      dir_name,
		                      linux_platform->m_lasterr);
	}

	//
	// Set the file limit
	//
	if(SCAP_FAILURE == scap_proc_fill_flimit(tinfo.tid, &tinfo)) {
		return scap_errprintf(error,
		                      0,
		                      "can't fill flimit for %s (%s)",
		                      dir_name,
		                      linux_platform->m_lasterr);
	}

	if(scap_cgroup_get_thread(&linux_platform->m_cgroups,
	                          dir_name,
	                          &tinfo.cgroups,
	                          linux_platform->m_lasterr) == SCAP_FAILURE) {
		return scap_errprintf(error,
		                      0,
		                      "can't fill cgroups for %s (%s)",
		                      dir_name,
		                      linux_platform->m_lasterr);
	}

	if(scap_proc_fill_pidns_start_ts(linux_platform->m_lasterr, &tinfo, dir_name) == SCAP_FAILURE) {
		// ignore errors
		// the thread may not have /proc visible so we shouldn't kill the scan if this fails
	}

	// These values should be read already from /status file, leave these
	// fallback functions for older kernels < 4.1
	if(tinfo.vtid == 0 && scap_get_vtid(linux_platform, tinfo.tid, &tinfo.vtid) == SCAP_FAILURE) {
		tinfo.vtid = tinfo.tid;
	}

	if(tinfo.vpid == 0 && scap_get_vpid(linux_platform, tinfo.tid, &tinfo.vpid) == SCAP_FAILURE) {
		tinfo.vpid = tinfo.pid;
	}

	//
	// set the current root of the process
	//
	res = read_procfs_proc_pid_root(data_dir, tinfo.root, sizeof(tinfo.root), error);
	if(res == SCAP_FAILURE) {
		return res;
	}

	//
	// set the loginuid
	//
	res = parse_procfs_proc_pid_loginuid(dir_name, &tinfo, error);
	if(res == SCAP_FAILURE) {
		return res;
	}

	// Container start time for host processes will be equal to when the
	// host init started
	struct stat dirstat;
	char proc_cmdline[SCAP_MAX_PATH_SIZE];
	snprintf(proc_cmdline, sizeof(proc_cmdline), "%scmdline", dir_name);
	if(stat(proc_cmdline, &dirstat) == 0) {
		tinfo.clone_ts = dirstat.st_ctim.tv_sec * SECOND_TO_NS + dirstat.st_ctim.tv_nsec;
	}

	// If tid is different from pid, this is a thread. It shares the files of its process unless
	// kcmp() says otherwise. Then the thread has fds of its own, read below.
	// `*files_ref_tid` carries the reference task from the leader to its threads in a full scan.
	if(tinfo.tid == tinfo.pid) {
		// A leader that exited is a zombie: it is dead, but it stays while its threads live.
		tinfo.flags = live_tid != 0 ? PPM_CL_CLOSED : 0;
		if(files_ref_tid != NULL) {
			*files_ref_tid = live_tid != 0 ? live_tid : tinfo.tid;
		}
	} else {
		tinfo.flags = PPM_CL_CLONE_THREAD;
		const uint64_t ref_tid = files_ref_tid != NULL && *files_ref_tid != 0
		                                 ? *files_ref_tid
		                                 : files_reference_tid(tinfo.pid);
		if(thread_shares_files(linux_platform, ref_tid, tinfo.tid)) {
			tinfo.flags |= PPM_CL_CLONE_FILES;
		}
	}

	if(SCAP_FAILURE == scap_proc_fill_exe_ino_ctime_mtime(linux_platform->m_lasterr,
	                                                      &tinfo,
	                                                      data_dir,
	                                                      target_name)) {
		return scap_errprintf(error,
		                      0,
		                      "can't fill exe writable access for %s (%s)",
		                      dir_name,
		                      linux_platform->m_lasterr);
	}

	if(SCAP_FAILURE == scap_proc_fill_exe_writable(linux_platform->m_lasterr,
	                                               &tinfo,
	                                               tinfo.uid,
	                                               tinfo.gid,
	                                               data_dir,
	                                               target_name)) {
		return scap_errprintf(error,
		                      0,
		                      "can't fill exe writable access for %s (%s)",
		                      dir_name,
		                      linux_platform->m_lasterr);
	}

	scap_threadinfo* new_tinfo = &tinfo;
	//
	// Done. Add the entry to the process table, or fire the notification callback
	//
	proclist->m_callbacks.m_proc_entry_cb(proclist->m_callbacks.m_callback_context,
	                                      error,
	                                      tinfo.tid,
	                                      &tinfo,
	                                      NULL,
	                                      &new_tinfo);

	// A thread that shares the files of its process has no fds of its own.
	if(new_tinfo->pid != new_tinfo->tid && (new_tinfo->flags & PPM_CL_CLONE_FILES)) {
		return SCAP_SUCCESS;
	}

	// The engine fetches the files of a process by its pid. Those are not the files of a thread
	// with fds of its own, and a zombie leader has none: read the fd directory instead.
	const bool must_fetch_sockets = *sockets_by_ns != (void*)-1;
	if(new_tinfo->pid == new_tinfo->tid && live_tid == 0) {
		res = linux_vtable_fetch_proc_files(linux_platform,
		                                    proclist,
		                                    new_tinfo,
		                                    must_fetch_sockets,
		                                    num_fds_ret,
		                                    error);
		if(res != SCAP_NOT_SUPPORTED) {
			return res;
		}
	}

	// Keyed by tid: a thread with its own table gets its own fds. The fds of a zombie leader's
	// live thread go to the leader (tid == pid).
	return scap_fd_scan_fd_dir(linux_platform,
	                           proclist,
	                           data_dir,
	                           new_tinfo->tid,
	                           new_tinfo,
	                           sockets_by_ns,
	                           devs,
	                           num_fds_ret,
	                           error);
}

// Read a single thread from the provided proc dir.
int32_t scap_proc_read_thread(struct scap_linux_platform* linux_platform,
                              struct scap_proclist* proclist,
                              char* procdirname,
                              uint64_t tid,
                              char* error,
                              bool scan_sockets) {
	struct scap_ns_socket_list* sockets_by_ns = NULL;
	struct scap_file_devs devs = {};

	char add_error[SCAP_LASTERR_SIZE];

	if(!scan_sockets) {
		sockets_by_ns = (void*)-1;
	}

	const int32_t res = scap_proc_add_from_proc(linux_platform,
	                                            proclist,
	                                            tid,
	                                            procdirname,
	                                            &sockets_by_ns,
	                                            &devs,
	                                            NULL,
	                                            NULL,
	                                            add_error);
	if(res != SCAP_SUCCESS) {
		scap_errprintf(error,
		               0,
		               "cannot add proc tid = %" PRIu64 ", dirname = %s, error=%s",
		               tid,
		               procdirname,
		               add_error);
	}

	if(scan_sockets && sockets_by_ns != NULL) {
		scap_fd_free_ns_sockets_list(&sockets_by_ns);
	}
	scap_fd_free_file_devs(&devs);

	return res;
}

// Return true if `str` stores the numeric directory name for a process/task under procfs.
static bool is_xid_filename(const char* str) {
	if(str == NULL || *str == '\0') {
		return false;
	}
	for(; *str != '\0'; str++) {
		if(!isdigit((unsigned char)*str)) {
			return false;
		}
	}
	return true;
}

// Scan all files in the main file table for all processes under /proc.
static int32_t fetch_procfs_procs_files(struct scap_linux_platform* linux_platform,
                                        struct scap_proclist* proclist,
                                        char* procfs_dir_path,
                                        char* error) {
	DIR* procfs_dir = opendir(procfs_dir_path);
	if(procfs_dir == NULL) {
		scap_errprintf(error, errno, "error opening the %s directory", procfs_dir_path);
		return SCAP_NOTFOUND;
	}

	// Do timing tracking only if one or both of the timing parameters is configured to non-zero.
	const bool do_timing = linux_platform->m_proc_scan_timeout_ms != SCAP_PROC_SCAN_TIMEOUT_NONE ||
	                       linux_platform->m_proc_scan_log_interval_ms != SCAP_PROC_SCAN_LOG_NONE;
	uint64_t monotonic_ts_context = SCAP_GET_CUR_TS_MS_CONTEXT_INIT;
	uint64_t start_ts_ms = 0;
	uint64_t last_log_ts_ms = 0;
	uint64_t last_proc_ts_ms = 0;
	uint64_t cur_ts_ms = 0;
	uint64_t min_proc_time_ms = UINT64_MAX;
	uint64_t max_proc_time_ms = 0;
	if(do_timing) {
		start_ts_ms = scap_get_monotonic_ts_ms(&monotonic_ts_context);
		last_log_ts_ms = start_ts_ms;
		last_proc_ts_ms = start_ts_ms;
	}

	uint64_t num_procs_processed = 0;
	uint64_t total_num_fds = 0;
	uint32_t last_pid_processed = 0;

	char procfs_proc_dir[SCAP_MAX_PATH_SIZE];
	struct scap_ns_socket_list* sockets_by_ns = NULL;
	struct scap_file_devs devs = {.mountinfo_timeout_ms =
	                                      linux_platform->m_proc_scan_mountinfo_timeout_ms};
	bool timeout_expired = false;

	while(!timeout_expired) {
		const struct dirent* procfs_dir_entry = readdir(procfs_dir);
		if(procfs_dir_entry == NULL) {
			break;
		}

		if(!is_xid_filename(procfs_dir_entry->d_name)) {
			continue;
		}

		// Gather the process PID, which is the directory name.
		const uint32_t pid = (uint32_t)atoi(procfs_dir_entry->d_name);

		snprintf(procfs_proc_dir, sizeof(procfs_proc_dir), "%s/%u/", procfs_dir_path, pid);

		// Gather all files for this process.
		uint64_t num_fds_this_proc;
		const int32_t res = scap_fd_scan_fd_dir(linux_platform,
		                                        proclist,
		                                        procfs_proc_dir,
		                                        pid,
		                                        NULL,
		                                        &sockets_by_ns,
		                                        &devs,
		                                        &num_fds_this_proc,
		                                        error);
		if(res != SCAP_SUCCESS) {
			continue;
		}

		// Process files successfully processed.
		last_pid_processed = pid;
		num_procs_processed++;
		total_num_fds += num_fds_this_proc;

		// After successful processing of a process, perform timing processing if configured.
		if(!do_timing) {
			continue;
		}

		cur_ts_ms = scap_get_monotonic_ts_ms(&monotonic_ts_context);
		const uint64_t total_elapsed_time_ms = cur_ts_ms - start_ts_ms;

		const uint64_t this_proc_elapsed_time_ms = cur_ts_ms - last_proc_ts_ms;
		last_proc_ts_ms = cur_ts_ms;

		if(this_proc_elapsed_time_ms < min_proc_time_ms) {
			min_proc_time_ms = this_proc_elapsed_time_ms;
		}
		if(this_proc_elapsed_time_ms > max_proc_time_ms) {
			max_proc_time_ms = this_proc_elapsed_time_ms;
		}

		if(linux_platform->m_proc_scan_log_interval_ms != SCAP_PROC_SCAN_LOG_NONE) {
			const uint64_t log_elapsed_time_ms = cur_ts_ms - last_log_ts_ms;
			if(log_elapsed_time_ms >= linux_platform->m_proc_scan_log_interval_ms) {
				scap_debug_log(linux_platform,
				               "proc_files_scan: %ld proc in %ld ms, avg=%ld/min=%ld/max=%ld, "
				               "last pid %ld, num_fds %ld",
				               num_procs_processed,
				               total_elapsed_time_ms,
				               total_elapsed_time_ms / num_procs_processed,
				               min_proc_time_ms,
				               max_proc_time_ms,
				               last_pid_processed,
				               total_num_fds);
				last_log_ts_ms = cur_ts_ms;
			}
		}

		if(linux_platform->m_proc_scan_timeout_ms != SCAP_PROC_SCAN_TIMEOUT_NONE) {
			if(total_elapsed_time_ms >= linux_platform->m_proc_scan_timeout_ms) {
				timeout_expired = true;
			}
		}
	}

	closedir(procfs_dir);
	if(sockets_by_ns != NULL) {
		scap_fd_free_ns_sockets_list(&sockets_by_ns);
	}
	scap_fd_warn_skipped_file_devs(linux_platform, &devs);
	scap_fd_free_file_devs(&devs);

	// Perform timing processing if configured.
	if(!do_timing) {
		return SCAP_SUCCESS;
	}

	cur_ts_ms = scap_get_monotonic_ts_ms(&monotonic_ts_context);
	const uint64_t total_elapsed_time_ms = cur_ts_ms - start_ts_ms;
	const uint64_t avg_proc_time_ms =
	        num_procs_processed != 0 ? total_elapsed_time_ms / num_procs_processed : 0;

	if(timeout_expired) {
		scap_debug_log(linux_platform,
		               "proc_files_scan TIMEOUT (%ld ms): %ld proc in %ld ms, "
		               "avg=%ld/min=%ld/max=%ld, last pid %ld, num_fds %ld",
		               linux_platform->m_proc_scan_timeout_ms,
		               num_procs_processed,
		               total_elapsed_time_ms,
		               avg_proc_time_ms,
		               min_proc_time_ms,
		               max_proc_time_ms,
		               last_pid_processed,
		               total_num_fds);
	} else if(linux_platform->m_proc_scan_log_interval_ms != SCAP_PROC_SCAN_LOG_NONE &&
	          num_procs_processed != 0) {
		scap_debug_log(linux_platform,
		               "proc_files_scan DONE: %ld proc in %ld ms, avg=%ld/min=%ld/max=%ld, "
		               "last pid %ld, num_fds %ld",
		               num_procs_processed,
		               total_elapsed_time_ms,
		               avg_proc_time_ms,
		               min_proc_time_ms,
		               max_proc_time_ms,
		               last_pid_processed,
		               total_num_fds);
	}

	return SCAP_SUCCESS;
}

//
// Scan a directory containing multiple processes under /proc
//
// `files_ref_tid` is the reference task of the process when scanning its threads, 0 otherwise.
static int32_t _scap_proc_scan_proc_dir_impl(struct scap_linux_platform* linux_platform,
                                             struct scap_proclist* proclist,
                                             char* procdirname,
                                             int parenttid,
                                             uint64_t files_ref_tid,
                                             struct scap_file_devs* devs,
                                             char* error) {
	DIR* dir_p;
	struct dirent* dir_entry_p;
	scap_threadinfo* tinfo;
	uint64_t tid;
	int32_t res = SCAP_SUCCESS;
	char childdir[SCAP_MAX_PATH_SIZE];

	uint64_t num_procs_processed = 0;
	uint64_t total_num_fds = 0;
	uint64_t last_tid_processed = 0;
	struct scap_ns_socket_list* sockets_by_ns = NULL;

	dir_p = opendir(procdirname);

	if(dir_p == NULL) {
		scap_errprintf(error, errno, "error opening the %s directory", procdirname);
		return SCAP_NOTFOUND;
	}

	// Do timing tracking only if:
	// - this is the top-level call (parenttid == -1)
	// - one or both of the timing parameters is configured to non-zero
	bool do_timing = (parenttid == -1) &&
	                 ((linux_platform->m_proc_scan_timeout_ms != SCAP_PROC_SCAN_TIMEOUT_NONE) ||
	                  (linux_platform->m_proc_scan_log_interval_ms != SCAP_PROC_SCAN_LOG_NONE));
	uint64_t monotonic_ts_context = SCAP_GET_CUR_TS_MS_CONTEXT_INIT;
	uint64_t start_ts_ms = 0;
	uint64_t last_log_ts_ms = 0;
	uint64_t last_proc_ts_ms = 0;
	uint64_t cur_ts_ms = 0;
	uint64_t min_proc_time_ms = UINT64_MAX;
	uint64_t max_proc_time_ms = 0;

	if(do_timing) {
		start_ts_ms = scap_get_monotonic_ts_ms(&monotonic_ts_context);
		last_log_ts_ms = start_ts_ms;
		last_proc_ts_ms = start_ts_ms;
	}

	bool timeout_expired = false;
	while(!timeout_expired) {
		dir_entry_p = readdir(dir_p);
		if(dir_entry_p == NULL) {
			break;
		}

		if(!is_xid_filename(dir_entry_p->d_name)) {
			continue;
		}

		//
		// Gather the process TID, which is the directory name
		//
		tid = atoi(dir_entry_p->d_name);

		//
		// If this is a recursive call for tasks of a parent process,
		// skip the main thread entry
		//
		if(parenttid != -1 && tid == parenttid) {
			continue;
		}

		//
		// This is the initial /proc scan so duplicate threads
		// are an error, or at least unexpected. Check the process
		// list to see if we've encountered this tid already
		//
		HASH_FIND_INT64(proclist->m_proclist, &tid, tinfo);
		if(tinfo != NULL) {
			ASSERT(false);
			res = scap_errprintf(error, 0, "duplicate process %" PRIu64, tid);
			break;
		}

		char add_error[SCAP_LASTERR_SIZE];

		//
		// We have a process that needs to be explored
		//
		uint64_t num_fds_this_proc;
		uint64_t ref_tid = files_ref_tid;
		res = scap_proc_add_from_proc(linux_platform,
		                              proclist,
		                              tid,
		                              procdirname,
		                              &sockets_by_ns,
		                              devs,
		                              &num_fds_this_proc,
		                              &ref_tid,
		                              add_error);
		if(res != SCAP_SUCCESS) {
			//
			// When a /proc lookup fails (while scanning the whole directory,
			// not just while looking up a single tid),
			// we should drop this thread/process completely.
			// We will fill the gap later, when the first event
			// for that process arrives.
			//
			//
			res = SCAP_SUCCESS;
			//
			// Continue because if we failed to read details of pid=1234,
			// it doesn’t say anything about pid=1235
			//
			continue;
		}

		//
		// See if this process includes tasks that need to be added
		// Note the use of recursion will re-enter this function for the childdir.
		//
		if(parenttid == -1 && !linux_platform->m_minimal_scan) {
			snprintf(childdir, sizeof(childdir), "%s/%u/task", procdirname, (int)tid);
			if(_scap_proc_scan_proc_dir_impl(linux_platform,
			                                 proclist,
			                                 childdir,
			                                 tid,
			                                 ref_tid,
			                                 devs,
			                                 error) == SCAP_FAILURE) {
				res = SCAP_FAILURE;
				break;
			}
		}

		// TID successfully processed.
		last_tid_processed = tid;
		num_procs_processed++;
		total_num_fds += num_fds_this_proc;

		// After successful processing of a process at the top level,
		// perform timing processing if configured.
		if(do_timing) {
			cur_ts_ms = scap_get_monotonic_ts_ms(&monotonic_ts_context);
			uint64_t total_elapsed_time_ms = cur_ts_ms - start_ts_ms;

			uint64_t this_proc_elapsed_time_ms = cur_ts_ms - last_proc_ts_ms;
			last_proc_ts_ms = cur_ts_ms;

			if(this_proc_elapsed_time_ms < min_proc_time_ms) {
				min_proc_time_ms = this_proc_elapsed_time_ms;
			}
			if(this_proc_elapsed_time_ms > max_proc_time_ms) {
				max_proc_time_ms = this_proc_elapsed_time_ms;
			}

			if(linux_platform->m_proc_scan_log_interval_ms != SCAP_PROC_SCAN_LOG_NONE) {
				uint64_t log_elapsed_time_ms = cur_ts_ms - last_log_ts_ms;
				if(log_elapsed_time_ms >= linux_platform->m_proc_scan_log_interval_ms) {
					scap_debug_log(linux_platform,
					               "scap_proc_scan: %ld proc in %ld ms, avg=%ld/min=%ld/max=%ld, "
					               "last pid %ld, num_fds %ld",
					               num_procs_processed,
					               total_elapsed_time_ms,
					               (total_elapsed_time_ms / (uint64_t)num_procs_processed),
					               min_proc_time_ms,
					               max_proc_time_ms,
					               last_tid_processed,
					               total_num_fds);
					last_log_ts_ms = cur_ts_ms;
				}
			}

			if(linux_platform->m_proc_scan_timeout_ms != SCAP_PROC_SCAN_TIMEOUT_NONE) {
				if(total_elapsed_time_ms >= linux_platform->m_proc_scan_timeout_ms) {
					timeout_expired = true;
				}
			}
		}
	}

	if(do_timing) {
		cur_ts_ms = scap_get_monotonic_ts_ms(&monotonic_ts_context);
		uint64_t total_elapsed_time_ms = cur_ts_ms - start_ts_ms;
		uint64_t avg_proc_time_ms =
		        (num_procs_processed != 0) ? (total_elapsed_time_ms / num_procs_processed) : 0;

		if(timeout_expired) {
			scap_debug_log(linux_platform,
			               "scap_proc_scan TIMEOUT (%ld ms): %ld proc in %ld ms, "
			               "avg=%ld/min=%ld/max=%ld, last pid %ld, num_fds %ld",
			               linux_platform->m_proc_scan_timeout_ms,
			               num_procs_processed,
			               total_elapsed_time_ms,
			               avg_proc_time_ms,
			               min_proc_time_ms,
			               max_proc_time_ms,
			               last_tid_processed,
			               total_num_fds);
		} else if((linux_platform->m_proc_scan_log_interval_ms != SCAP_PROC_SCAN_LOG_NONE) &&
		          (num_procs_processed != 0)) {
			scap_debug_log(linux_platform,
			               "scap_proc_scan DONE: %ld proc in %ld ms, avg=%ld/min=%ld/max=%ld, last "
			               "pid %ld, num_fds %ld",
			               num_procs_processed,
			               total_elapsed_time_ms,
			               avg_proc_time_ms,
			               min_proc_time_ms,
			               max_proc_time_ms,
			               last_tid_processed,
			               total_num_fds);
		}
	}

	closedir(dir_p);
	if(sockets_by_ns != NULL) {
		scap_fd_free_ns_sockets_list(&sockets_by_ns);
	}
	return res;
}

int32_t scap_linux_getpid_global(struct scap_platform* platform, int64_t* pid, char* error) {
	const struct scap_linux_platform* linux_platform = (struct scap_linux_platform*)platform;

	if(linux_platform->m_linux_vtable && linux_platform->m_linux_vtable->getpid_global) {
		return linux_platform->m_linux_vtable->getpid_global(linux_platform->m_engine, pid, error);
	}

	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename, sizeof(filename), "%s/proc/self/status", scap_get_host_root());
	const int fd = open(filename, O_RDONLY, 0);
	if(fd == -1) {
		ASSERT(false);
		return scap_errprintf(error, errno, "can't open status file %s", filename);
	}

	// note: the "Tgid:" field appears early in the file (typically in the first few lines), so
	// reading only the first 512 bytes is sufficient to locate it reliably.
	char buff[512];
	const ssize_t read_bytes = read_exact(fd, buff, sizeof(buff) - 1);
	close(fd);
	if(read_bytes <= 0) {
		ASSERT(false);
		return scap_errprintf(error, errno, "can't read status file %s", filename);
	}
	buff[read_bytes] = '\0';

	const char* const line_start = strstr(buff, "Tgid:");
	if(line_start == NULL) {
		ASSERT(false);
		return scap_errprintf(error, 0, "can't find tgid in status file %s", filename);
	}

	uint64_t tgid;
	if(!str_parse_u64(line_start, sizeof("Tgid:") - 1, 10, &tgid)) {
		ASSERT(false);
		return scap_errprintf(error, 0, "can't parse tgid in status file %s", filename);
	}

	*pid = (int64_t)tgid;
	return SCAP_SUCCESS;
}

int32_t scap_linux_proc_get(struct scap_platform* platform, int64_t tid, bool scan_sockets) {
	struct scap_linux_platform* linux_platform = (struct scap_linux_platform*)platform;
	struct scap_proclist* proclist = &platform->m_proclist;
	char* error = linux_platform->m_lasterr;

	if(tid <= 0) {
		return scap_errprintf(error, 0, "expected positive thread id, got: %ld", tid);
	}

	scap_threadinfo tinfo_storage;
	scap_threadinfo* tinfo = &tinfo_storage;
	int32_t res = linux_vtable_fetch_thread(linux_platform, proclist, tid, tinfo, error);
	if(res == SCAP_NOT_SUPPORTED) {
		// Fall back to procfs process lookup.
		char proc_dir[SCAP_MAX_PATH_SIZE];
		snprintf(proc_dir, sizeof(proc_dir), "%s/proc", scap_get_host_root());
		return scap_proc_read_thread(linux_platform, proclist, proc_dir, tid, error, scan_sockets);
	}

	// Do not proceed with file information gathering if we encountered an error.
	if(res != SCAP_SUCCESS) {
		return res;
	}

	// Retrieve files only if this is the main thread.
	if(tinfo->pid != tinfo->tid) {
		return SCAP_SUCCESS;
	}

	// Try to fetch the process files leveraging linux vtable's API.
	uint64_t num_files_fetched = 0;
	res = linux_vtable_fetch_proc_files(linux_platform,
	                                    proclist,
	                                    tinfo,
	                                    scan_sockets,
	                                    &num_files_fetched,
	                                    error);
	if(res != SCAP_NOT_SUPPORTED) {
		return res;
	}

	// Fall back to procfs process files lookup.
	char dir_name[SCAP_MAX_PATH_SIZE];
	snprintf(dir_name, sizeof(dir_name), "%s/proc/%lu/", scap_get_host_root(), tinfo->pid);
	struct scap_ns_socket_list* sockets_by_ns = NULL;
	if(!scan_sockets) {
		sockets_by_ns = (void*)-1;
	}
	struct scap_file_devs devs = {};
	res = scap_fd_scan_fd_dir(linux_platform,
	                          proclist,
	                          dir_name,
	                          tinfo->pid,
	                          tinfo,
	                          &sockets_by_ns,
	                          &devs,
	                          &num_files_fetched,
	                          error);
	if(sockets_by_ns != NULL && sockets_by_ns != (void*)-1) {
		scap_fd_free_ns_sockets_list(&sockets_by_ns);
	}
	scap_fd_free_file_devs(&devs);
	return res;
}

bool scap_linux_is_thread_alive(struct scap_platform* platform,
                                int64_t pid,
                                int64_t tid,
                                const char* comm) {
	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename,
	         sizeof(filename),
	         "%s/proc/%" PRId64 "/task/%" PRId64 "/comm",
	         scap_get_host_root(),
	         pid,
	         tid);
	const int fd = open(filename, O_RDONLY, 0);
	if(fd == -1) {
		// If `/proc/<pid>/task/<tid>/comm` does not exist but `/proc/<pid>/task/<tid>/exe` does
		// exist, we assume we're on an ancient OS like RHEL5 and we return true. This could
		// generate some false positives on such old distros, and we're going to accept it.
		snprintf(filename,
		         sizeof(filename),
		         "%s/proc/%" PRId64 "/task/%" PRId64 "/exe",
		         scap_get_host_root(),
		         pid,
		         tid);
		return faccessat(AT_FDCWD, filename, F_OK, 0) == 0;
	}

	char buff[TASK_COMM_LEN];
	const ssize_t read_bytes = read_exact(fd, buff, sizeof(buff));
	close(fd);
	if(read_bytes <= 0) {
		return false;
	}
	buff[read_bytes - 1] = '\0';  // Replace trailing '\n', if present.
	return strncmp(buff, comm, strlen(comm)) == 0;
}

int32_t scap_linux_refresh_proc_table(struct scap_platform* platform,
                                      struct scap_proclist* proclist) {
	struct scap_linux_platform* linux_platform = (struct scap_linux_platform*)platform;
	char* error = linux_platform->m_lasterr;

	if(proclist->m_proclist) {
		scap_proc_free_table(proclist);
		proclist->m_proclist = NULL;
	}

	scap_cgroup_enable_cache(&linux_platform->m_cgroups);
	proclist->m_callbacks.m_refresh_start_cb(proclist->m_callbacks.m_callback_context);

	// Try to fetch all threads leveraging linux vtable's API.
	int32_t res = linux_vtable_fetch_threads(linux_platform, proclist, error);
	if(res == SCAP_NOT_SUPPORTED) {
		// Fall back to procfs processes lookup.
		char procfs_dir_path[SCAP_MAX_PATH_SIZE];
		snprintf(procfs_dir_path, sizeof(procfs_dir_path), "%s/proc", scap_get_host_root());
		struct scap_file_devs devs = {.mountinfo_timeout_ms =
		                                      linux_platform->m_proc_scan_mountinfo_timeout_ms};
		res = _scap_proc_scan_proc_dir_impl(linux_platform,
		                                    proclist,
		                                    procfs_dir_path,
		                                    -1,
		                                    0,
		                                    &devs,
		                                    error);
		scap_fd_warn_skipped_file_devs(linux_platform, &devs);
		scap_fd_free_file_devs(&devs);
		goto cleanup;
	}

	// Do not proceed with files information gathering if we encountered an error.
	if(res != SCAP_SUCCESS) {
		goto cleanup;
	}

	// Try to fetch all processes files leveraging linux vtable's API.
	res = linux_vtable_fetch_procs_files(linux_platform, proclist, error);
	if(res == SCAP_NOT_SUPPORTED) {
		// Fall back to procfs files lookup.
		char procfs_dir_path[SCAP_MAX_PATH_SIZE];
		snprintf(procfs_dir_path, sizeof(procfs_dir_path), "%s/proc", scap_get_host_root());
		res = fetch_procfs_procs_files(linux_platform, proclist, procfs_dir_path, error);
	}

cleanup:
	proclist->m_callbacks.m_refresh_end_cb(proclist->m_callbacks.m_callback_context);
	scap_cgroup_clear_cache(&linux_platform->m_cgroups);
	return res;
}

int32_t scap_linux_get_threadlist(struct scap_platform* platform,
                                  struct ppm_proclist_info** procinfo_p,
                                  char* lasterr) {
	struct scap_linux_platform* linux_platform = (struct scap_linux_platform*)platform;

	if(linux_platform->m_linux_vtable && linux_platform->m_linux_vtable->get_threadlist) {
		return linux_platform->m_linux_vtable->get_threadlist(linux_platform->m_engine,
		                                                      procinfo_p,
		                                                      lasterr);
	}

	DIR* dir_p = NULL;
	FILE* fp = NULL;
	DIR* taskdir_p = NULL;
	struct dirent* dir_entry_p;
	char procdirname[SCAP_MAX_PATH_SIZE];

	if(*procinfo_p == NULL) {
		if(scap_alloc_proclist_info(procinfo_p, SCAP_DRIVER_PROCINFO_INITIAL_SIZE, lasterr) ==
		   false) {
			return SCAP_FAILURE;
		}
	}

	(*procinfo_p)->n_entries = 0;

	snprintf(procdirname, sizeof(procdirname), "%s/proc", scap_get_host_root());

	dir_p = opendir(procdirname);
	if(dir_p == NULL) {
		scap_errprintf(lasterr, errno, "error opening the %s directory", procdirname);
		goto error;
	}

	while((dir_entry_p = readdir(dir_p)) != NULL) {
		char tasksdirname[SCAP_MAX_PATH_SIZE];
		struct dirent* taskdir_entry_p;

		if(!is_xid_filename(dir_entry_p->d_name)) {
			continue;
		}

		snprintf(tasksdirname,
		         sizeof(tasksdirname),
		         "%s/%s/task",
		         procdirname,
		         dir_entry_p->d_name);

		taskdir_p = opendir(tasksdirname);
		if(taskdir_p == NULL) {
			scap_errprintf(lasterr, errno, "error opening the %s directory", tasksdirname);
			continue;
		}

		while((taskdir_entry_p = readdir(taskdir_p)) != NULL) {
			char filename[SCAP_MAX_PATH_SIZE];
			unsigned long utime;
			unsigned long stime;
			int tid;

			if(!is_xid_filename(taskdir_entry_p->d_name)) {
				continue;
			}

			snprintf(filename,
			         sizeof(filename),
			         "%s/%s/stat",
			         tasksdirname,
			         taskdir_entry_p->d_name);

			fp = fopen(filename, "r");
			if(fp == NULL) {
				continue;
			}

			if(fscanf(fp,
			          "%d %*[^)] %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %lu %lu",
			          &tid,
			          &utime,
			          &stime) != 3) {
				fclose(fp);
				fp = NULL;
				continue;
			}

			if((*procinfo_p)->n_entries == (*procinfo_p)->max_entries) {
				if(!scap_alloc_proclist_info(procinfo_p, (*procinfo_p)->n_entries + 256, lasterr)) {
					goto error;
				}
			}

			(*procinfo_p)->entries[(*procinfo_p)->n_entries].pid = tid;
			(*procinfo_p)->entries[(*procinfo_p)->n_entries].utime = utime;
			(*procinfo_p)->entries[(*procinfo_p)->n_entries].stime = stime;
			++(*procinfo_p)->n_entries;

			fclose(fp);
			fp = NULL;
		}

		closedir(taskdir_p);
		taskdir_p = NULL;
	}

error:
	if(taskdir_p) {
		closedir(taskdir_p);
		taskdir_p = NULL;
	}

	if(dir_p) {
		closedir(dir_p);
		dir_p = NULL;
	}

	if(fp) {
		fclose(fp);
		fp = NULL;
	}

	return SCAP_SUCCESS;
}

int32_t scap_linux_get_fdlist(struct scap_platform* platform,
                              scap_threadinfo* tinfo,
                              char* lasterr) {
	if(!tinfo) {
		return scap_errprintf(lasterr, 0, "tinfo must be non-NULL");
	}

	struct scap_linux_platform* linux_platform = (struct scap_linux_platform*)platform;
	struct scap_proclist* proclist = &platform->m_proclist;

	// Try to fetch all process files leveraging linux vtable's API.
	int32_t res =
	        linux_vtable_fetch_proc_files(linux_platform, proclist, tinfo, true, NULL, lasterr);
	if(res != SCAP_NOT_SUPPORTED) {
		return res;
	}

	// Fall back to procfs process files lookup (main thread only).
	char proc_dir[SCAP_MAX_PATH_SIZE];
	snprintf(proc_dir, sizeof(proc_dir), "%s/proc/%lu/", scap_get_host_root(), tinfo->pid);
	struct scap_ns_socket_list* sockets_by_ns = NULL;
	struct scap_file_devs devs = {};
	res = scap_fd_scan_fd_dir(linux_platform,
	                          proclist,
	                          proc_dir,
	                          tinfo->pid,
	                          tinfo,
	                          &sockets_by_ns,
	                          &devs,
	                          NULL,
	                          lasterr);
	if(sockets_by_ns != NULL) {
		scap_fd_free_ns_sockets_list(&sockets_by_ns);
	}
	scap_fd_free_file_devs(&devs);
	return res;
}

int32_t scap_linux_get_fdinfo(struct scap_platform* platform,
                              scap_threadinfo* tinfo,
                              const int fd,
                              char* lasterr) {
	if(!tinfo) {
		return scap_errprintf(lasterr, 0, "tinfo must be non-NULL");
	}

	if(fd < 0) {
		return scap_errprintf(lasterr, 0, "fd must be non-negative");
	}

	const struct scap_linux_platform* linux_platform = (struct scap_linux_platform*)platform;
	struct scap_proclist* proclist = &platform->m_proclist;

	// A thread that does not share the files of its process has fds of its own. The engine fetches
	// the files of a process by its pid, so read the fd directory of the thread instead, and report
	// the fd for the thread.
	const bool own_files = tinfo->tid != tinfo->pid && !(tinfo->flags & PPM_CL_CLONE_FILES);

	// Try to fetch the process file leveraging linux vtable's API.
	int32_t res = SCAP_NOT_SUPPORTED;
	if(!own_files) {
		res = linux_vtable_fetch_proc_file(linux_platform, proclist, tinfo->pid, fd, lasterr);
		if(res != SCAP_NOT_SUPPORTED) {
			return res;
		}
	}

	// Fall back to procfs file lookup.
	char proc_dir[SCAP_MAX_PATH_SIZE];
	if(own_files) {
		snprintf(proc_dir,
		         sizeof(proc_dir),
		         "%s/proc/%lu/task/%lu/",
		         scap_get_host_root(),
		         tinfo->pid,
		         tinfo->tid);
	} else {
		snprintf(proc_dir, sizeof(proc_dir), "%s/proc/%lu/", scap_get_host_root(), tinfo->pid);
	}
	struct scap_ns_socket_list* sockets_by_ns = NULL;
	struct scap_file_devs devs = {};
	res = scap_fd_get_fdinfo(linux_platform,
	                         proclist,
	                         proc_dir,
	                         (uint32_t)(own_files ? tinfo->tid : tinfo->pid),
	                         tinfo,
	                         fd,
	                         &sockets_by_ns,
	                         &devs,
	                         lasterr);
	if(sockets_by_ns != NULL) {
		scap_fd_free_ns_sockets_list(&sockets_by_ns);
	}
	scap_fd_free_file_devs(&devs);
	return res;
}

int32_t scap_linux_get_file_path(struct scap_platform* platform,
                                 const int64_t pid,
                                 const int64_t fd,
                                 char* path_buff,
                                 const size_t path_buff_len,
                                 size_t* path_len,
                                 char* lasterr) {
	SCAP_ASSERT_OR_RETURN(pid <= 0, lasterr, 0, "bug: pid must be positive");
	SCAP_ASSERT_OR_RETURN(fd < 0, lasterr, 0, "bug: fd must be non-negative");
	SCAP_ASSERT_OR_RETURN(!path_buff, lasterr, 0, "bug: path buffer must be non-NULL");
	SCAP_ASSERT_OR_RETURN(!path_buff_len, lasterr, 0, "bug: path buffer len must not be zero");
	SCAP_ASSERT_OR_RETURN(!path_len, lasterr, 0, "bug: path len pointer must non-NULL");

	char filename[SCAP_MAX_PATH_SIZE];
	snprintf(filename,
	         sizeof(filename),
	         "%s/proc/%" PRId64 "/fd/%" PRId64,
	         scap_get_host_root(),
	         pid,
	         fd);
	const ssize_t bytes_read = readlink(filename, path_buff, path_buff_len - 1);
	if(bytes_read <= 0) {
		return scap_errprintf(lasterr, errno, "readlink() failed on %s", filename);
	}
	path_buff[bytes_read] = '\0';
	*path_len = (size_t)bytes_read;
	return SCAP_SUCCESS;
}
