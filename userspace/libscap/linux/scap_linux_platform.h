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

#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#include <libscap/linux/scap_cgroup.h>
#include <libscap/scap_platform_impl.h>
#include <libscap/engine_handle.h>
#include <libscap/scap_log.h>

struct scap_mountinfo;

/* Fetch APIs callbacks and related context. */
struct scap_fetch_callbacks {
	proc_entry_callback proc_entry_cb;
	void* ctx;
};

struct scap_linux_vtable {
	/**
	 * @brief get the vpid of a process
	 * @param engine wraps the pointer to the engine-specific handle
	 * @param pid the pid of the process to check
	 * @param vpid output parameter, pointer to the vpid
	 * @return SCAP_SUCCESS or a failure code
	 *
	 * `vpid` is the pid as seen by the process itself, i.e. within its
	 * PID namespace
	 */
	int32_t (*get_vpid)(struct scap_engine_handle engine, uint64_t pid, int64_t* vpid);

	/**
	 * @brief get the vtid of a process
	 * @param engine wraps the pointer to the engine-specific handle
	 * @param tid the tid of the process to check
	 * @param vtid output parameter, pointer to the vtid
	 * @return SCAP_SUCCESS or a failure code
	 *
	 * `vtid` is the tid as seen by the process itself, i.e. within its
	 * PID namespace
	 */
	int32_t (*get_vtid)(struct scap_engine_handle engine, uint64_t tid, int64_t* vtid);

	/**
	 * @brief get the current process id in the init pid namespace
	 * @param engine wraps the pointer to the engine-specific handle
	 * @param pid output parameter, pointer to the pid
	 * @param error a SCAP_LASTERR_SIZE buffer for error messages
	 * @return SCAP_SUCCESS or a failure code
	 */
	int32_t (*getpid_global)(struct scap_engine_handle engine, int64_t* pid, char* error);

	/**
	 * @brief get the list of all threads in the system, with their cpu usage
	 * @param engine wraps the pointer to the engine-specific handle
	 * @param procinfo_p pointer to a pointer to the resulting list
	 * @param lasterr pointer to a buffer of SCAP_LASTERR_SIZE bytes
	 *                for the error message (if any)
	 * @return SCAP_SUCCESS or a failure code
	 *
	 * `procinfo_p` must not be NULL, but `*procinfo_p` may be; the returned
	 * list will be (re)allocated on demand
	 */
	int32_t (*get_threadlist)(struct scap_engine_handle engine,
	                          struct ppm_proclist_info** procinfo_p,
	                          char* lasterr);

	/**
	 * @brief Fetches a single thread and passes it to the proper callback.
	 * @param engine wraps the pointer to the engine-specific handle
	 * @param callbacks pointer to fetch APIs callbacks
	 * @param tid the thread id
	 * @param tinfo pointer to thread that is populated, on success, with the fetched information
	 * @param error pointer to a buffer of SCAP_LASTERR_SIZE bytes for the error message (if any)
	 * @return SCAP_SUCCESS on success, SCAP_NOT_SUPPORTED if the operation is not supported,
	 * SCAP_NOTFOUND if the thread is not found or any other SCAP_* failure code
	 */
	int32_t (*fetch_thread)(struct scap_engine_handle engine,
	                        const struct scap_fetch_callbacks* callbacks,
	                        uint32_t tid,
	                        scap_threadinfo* tinfo,
	                        char* error);

	/**
	 * @brief Fetches all threads and passes them to the proper callback.
	 * @param engine wraps the pointer to the engine-specific handle
	 * @param callbacks pointer to fetch APIs callbacks
	 * @param error pointer to a buffer of SCAP_LASTERR_SIZE bytes for the error message (if any)
	 * @return SCAP_SUCCESS on success, SCAP_NOT_SUPPORTED if the operation is not supported, or any
	 * other SCAP_* failure code
	 */
	int32_t (*fetch_threads)(struct scap_engine_handle engine,
	                         const struct scap_fetch_callbacks* callbacks,
	                         char* error);

	/**
	 * @brief Fetches a single file from the main file table of single process and passes it to the
	 * proper callback.
	 * @param engine wraps the pointer to the engine-specific handle
	 * @param callbacks pointer to fetch APIs callbacks
	 * @param pid the process id the file to be fetched belongs to
	 * @param fd the file descriptor of the file to be fetched
	 * @param error pointer to a buffer of SCAP_LASTERR_SIZE bytes for the error message (if any)
	 * @return SCAP_SUCCESS on success, SCAP_NOT_SUPPORTED if the operation is not supported, or any
	 * other SCAP_* failure code
	 */
	int32_t (*fetch_proc_file)(struct scap_engine_handle engine,
	                           const struct scap_fetch_callbacks* callbacks,
	                           uint32_t pid,
	                           uint32_t fd,
	                           char* error);

	/**
	 * @brief Fetches all files from the main file table of a single process and passes them to the
	 * proper callback.
	 * @param engine wraps the pointer to the engine-specific handle
	 * @param callbacks pointer to fetch APIs callbacks
	 * @param pid the process id the file to be fetched belongs to
	 * @param must_fetch_sockets a boolean indicating if sockets must be fetched or not
	 * @param num_files_fetched a pointer to the location where the number of fetched files is
	 * stored on success. A `NULL` pointer instructs the API to avoid returning the number
	 * @param error pointer to a buffer of SCAP_LASTERR_SIZE bytes for the error message (if any)
	 * @return SCAP_SUCCESS on success, SCAP_NOT_SUPPORTED if the operation is not supported, or any
	 * other SCAP_* failure code
	 */
	int32_t (*fetch_proc_files)(struct scap_engine_handle engine,
	                            const struct scap_fetch_callbacks* callbacks,
	                            uint32_t pid,
	                            bool must_fetch_sockets,
	                            uint64_t* num_files_fetched,
	                            char* error);

	/**
	 * @brief Fetches all files from the main file tables of all processes and passes them to the
	 * proper callback.
	 * @param engine wraps the pointer to the engine-specific handle
	 * @param callbacks pointer to fetch APIs callbacks
	 * @param error pointer to a buffer of SCAP_LASTERR_SIZE bytes for the error message (if any)
	 * @return SCAP_SUCCESS on success, SCAP_NOT_SUPPORTED if the operation is not supported, or any
	 * other SCAP_* failure code
	 */
	int32_t (*fetch_procs_files)(struct scap_engine_handle engine,
	                             const struct scap_fetch_callbacks* callbacks,
	                             char* error);
};

struct scap_linux_platform {
	struct scap_platform m_generic;

	char* m_lasterr;
	struct scap_mountinfo* m_dev_list;
	uint32_t m_fd_lookup_limit;
	bool m_minimal_scan;
	struct scap_cgroup_interface m_cgroups;

	// /proc scan parameters
	uint64_t m_proc_scan_timeout_ms;
	uint64_t m_proc_scan_log_interval_ms;
	uint64_t m_proc_scan_mountinfo_timeout_ms;

	falcosecurity_log_fn m_log_fn;

	// kcmp() in the /proc scan. m_kcmp_usable: 0 not checked yet, 1 the scanned pids are valid
	// kcmp() arguments, -1 they are not.
	int8_t m_kcmp_usable;
	bool m_kcmp_error_logged;

	struct scap_engine_handle m_engine;
	const struct scap_linux_vtable* m_linux_vtable;
};

struct scap_platform* scap_linux_alloc_platform(scap_proc_callbacks proc_callbacks);

/**
 * @brief A lightweight Linux platform that only collects static host information
 *
 * This is useful with source plugins that do not handle syscall data but still want access
 * to some info about the machine they're running on. Currently collected data includes:
 * - machine info
 * - agent info
 * - interface list
 */
struct scap_linux_hostinfo_platform {
	struct scap_platform m_generic;
};

struct scap_platform* scap_linux_hostinfo_alloc_platform();

#ifdef __cplusplus
};
#endif
