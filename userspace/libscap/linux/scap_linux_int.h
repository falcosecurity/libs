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

#include <stdbool.h>
#include <stdint.h>

#include <libscap/uthash_ext.h>

typedef struct scap_fdinfo scap_fdinfo;

struct scap_ns_socket_list {
	int64_t net_ns;
	scap_fdinfo* sockets;
	UT_hash_handle hh;
};

struct scap_file_dev;
struct scap_file_devs {
	struct scap_file_dev* entries;  // by mount id
	uint64_t mountinfo_timeout_ms;  // the limit for mountinfo_ns, 0 for no limit
	uint64_t mountinfo_ns;          // the time spent on mountinfo files
	uint32_t mountinfo_tid;         // the task of the last mountinfo read
	uint64_t skipped_files;         // files without a device number because of the time limit
};

struct ppm_proclist_info;
struct scap_platform;
struct scap_linux_platform;
struct scap_proclist;
typedef struct scap_threadinfo scap_threadinfo;

typedef struct _scap_agent_info scap_agent_info;
typedef struct _scap_machine_info scap_machine_info;

void scap_os_get_agent_info(scap_agent_info* agent_info);
int32_t scap_os_get_machine_info(scap_machine_info* machine_info, char* lasterr);
int32_t scap_linux_create_iflist(struct scap_platform* platform);
int32_t scap_linux_create_userlist(struct scap_platform* platform);

uint32_t scap_linux_get_device_by_mount_id(struct scap_platform* platform,
                                           int64_t tid,
                                           unsigned long requested_mount_id);
int32_t scap_linux_proc_get(struct scap_platform* platform, int64_t tid, bool scan_sockets);
int32_t scap_linux_refresh_proc_table(struct scap_platform* platform,
                                      struct scap_proclist* proclist);
bool scap_linux_is_thread_alive(struct scap_platform* platform,
                                int64_t pid,
                                int64_t tid,
                                const char* comm);
int32_t scap_linux_getpid_global(struct scap_platform* platform, int64_t* pid, char* error);
int32_t scap_linux_get_threadlist(struct scap_platform* platform,
                                  struct ppm_proclist_info** procinfo_p,
                                  char* lasterr);
int32_t scap_linux_get_fdlist(struct scap_platform* platform,
                              struct scap_threadinfo* tinfo,
                              char* lasterr);
int32_t scap_linux_get_fdinfo(struct scap_platform* platform,
                              struct scap_threadinfo* tinfo,
                              int fd,
                              char* lasterr);
int32_t scap_linux_get_file_path(struct scap_platform* platform,
                                 int64_t pid,
                                 int64_t fd,
                                 char* path_buff,
                                 size_t path_buff_len,
                                 size_t* path_len,
                                 char* lasterr);

// read all sockets and add them to the socket table hashed by their ino
int32_t scap_fd_read_sockets(char* procdir, struct scap_ns_socket_list* sockets, char* error);
void scap_fd_free_ns_sockets_list(struct scap_ns_socket_list** sockets);
void scap_fd_free_file_devs(struct scap_file_devs* devs);
// log a warning if the time limit for mountinfo files left some files without a device number
void scap_fd_warn_skipped_file_devs(struct scap_linux_platform const* linux_platform,
                                    struct scap_file_devs const* devs);
// read the file descriptors for a given process directory
int32_t scap_fd_scan_fd_dir(struct scap_linux_platform* linux_platform,
                            struct scap_proclist* proclist,
                            char* procdir,
                            uint32_t tid,
                            scap_threadinfo* pi,
                            struct scap_ns_socket_list** sockets_by_ns,
                            struct scap_file_devs* devs,
                            uint64_t* num_fds_ret,
                            char* error);
// read the file descriptor info for a given process directory, and report it for `tid`
int32_t scap_fd_get_fdinfo(struct scap_linux_platform const* linux_platform,
                           struct scap_proclist* proclist,
                           char* procdir,
                           uint32_t tid,
                           scap_threadinfo* tinfo,
                           int fd,
                           struct scap_ns_socket_list** sockets_by_ns,
                           struct scap_file_devs* devs,
                           char* error);
