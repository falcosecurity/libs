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

#ifndef _WIN32
#include <unistd.h>
#include <limits.h>
#endif
#include <stdio.h>
#include <inttypes.h>
#include <libscap/strl.h>
#include <libsinsp/sinsp_int.h>
#include <libscap/scap-int.h>
#include <libsinsp/user.h>

extern sinsp_evttables g_infotables;

static void copy_ipv6_address(uint32_t (&dest)[4], const uint32_t (&src)[4]) {
	dest[0] = src[0];
	dest[1] = src[1];
	dest[2] = src[2];
	dest[3] = src[3];
}

sinsp_threadinfo::sinsp_threadinfo(const std::shared_ptr<ctor_params>& params):
        extensible_struct(params->thread_manager_dyn_fields),
        m_params{params},
        m_fdtable{params->fdtable_factory.create_shared()},
        m_args_table_adapter("args", m_args),
        m_env_table_adapter("env", m_env),
        m_cgroups_table_adapter("cgroups", m_cgroups) {
	init();
}

libsinsp::state::static_field_infos sinsp_threadinfo::get_static_fields() {
	using self = sinsp_threadinfo;

	libsinsp::state::static_field_infos ret;
	// todo(jasondellaluce): support missing fields that are vectors, maps, or sub-tables
	DEFINE_STATIC_FIELD(ret, self, m_tid, "tid");
	DEFINE_STATIC_FIELD(ret, self, m_pid, "pid");
	libsinsp::state::define_static_field<int64_t>(
	        ret,
	        "ptid",
	        [](const void* in, size_t) -> libsinsp::state::borrowed_state_data {
		        auto c = static_cast<const self*>(in);
		        return libsinsp::state::borrowed_state_data::from<SS_PLUGIN_ST_INT64, int64_t>(
		                c->get_ptid());
	        },
	        [](void* in, size_t, const libsinsp::state::borrowed_state_data& in_data) {
		        auto c = static_cast<self*>(in);
		        int64_t ptid;
		        in_data.copy_to<SS_PLUGIN_ST_INT64, int64_t>(ptid);
		        c->set_ptid(ptid);
	        });
	DEFINE_STATIC_FIELD(ret, self, m_reaper_tid, "reaper_tid");
	DEFINE_STATIC_FIELD(ret, self, m_sid, "sid");
	DEFINE_STATIC_FIELD(ret, self, m_comm, "comm");
	DEFINE_STATIC_FIELD(ret, self, m_exe, "exe");
	DEFINE_STATIC_FIELD(ret, self, m_exepath, "exe_path");
	DEFINE_STATIC_FIELD(ret, self, m_exe_writable, "exe_writable");
	DEFINE_STATIC_FIELD(ret, self, m_exe_upper_layer, "exe_upper_layer");
	DEFINE_STATIC_FIELD(ret, self, m_exe_lower_layer, "exe_lower_layer");
	DEFINE_STATIC_FIELD(ret, self, m_exe_from_memfd, "exe_from_memfd");
	libsinsp::state::define_static_field<libsinsp::state::base_table*>(
	        ret,
	        "args",
	        [](const void* in, size_t) -> libsinsp::state::borrowed_state_data {
		        auto c = static_cast<const self*>(in);
		        c->materialize_args();
		        return libsinsp::state::borrowed_state_data::
		                from<SS_PLUGIN_ST_TABLE, const libsinsp::state::base_table*>(
		                        &c->m_args_table_adapter);
	        },
	        [](void*, size_t, const libsinsp::state::borrowed_state_data&) {
		        throw sinsp_exception("attempt to write to read-only static struct field: args");
	        },
	        true);
	libsinsp::state::define_static_field<libsinsp::state::base_table*>(
	        ret,
	        "env",
	        [](const void* in, size_t) -> libsinsp::state::borrowed_state_data {
		        auto c = static_cast<const self*>(in);
		        return libsinsp::state::borrowed_state_data::
		                from<SS_PLUGIN_ST_TABLE, const libsinsp::state::base_table*>(
		                        &c->get_main_thread_or_self()->m_env_table_adapter);
	        },
	        [](void*, size_t, const libsinsp::state::borrowed_state_data&) {
		        throw sinsp_exception("attempt to write to read-only static struct field: env");
	        },
	        true);
	libsinsp::state::define_static_field<libsinsp::state::base_table*>(
	        ret,
	        "cgroups",
	        [](const void* in, size_t) -> libsinsp::state::borrowed_state_data {
		        auto c = static_cast<const self*>(in);
		        c->materialize_cgroups();
		        return libsinsp::state::borrowed_state_data::
		                from<SS_PLUGIN_ST_TABLE, const libsinsp::state::base_table*>(
		                        &c->m_cgroups_table_adapter);
	        },
	        [](void*, size_t, const libsinsp::state::borrowed_state_data&) {
		        throw sinsp_exception("attempt to write to read-only static struct field: cgroups");
	        },
	        true);
	DEFINE_STATIC_FIELD(ret, self, m_flags, "flags");
	libsinsp::state::define_static_field<int64_t>(
	        ret,
	        "fd_limit",
	        [](const void* in, size_t) -> libsinsp::state::borrowed_state_data {
		        auto c = static_cast<const self*>(in);
		        return libsinsp::state::borrowed_state_data::from<SS_PLUGIN_ST_INT64, int64_t>(
		                c->get_main_thread_or_self()->m_fdlimit);
	        },
	        [](void* in, size_t, const libsinsp::state::borrowed_state_data& in_data) {
		        auto c = static_cast<self*>(in);
		        in_data.copy_to<SS_PLUGIN_ST_INT64, int64_t>(
		                c->get_main_thread_or_self()->m_fdlimit);
	        });
	DEFINE_STATIC_FIELD(ret, self, m_uid, "uid");
	DEFINE_STATIC_FIELD(ret, self, m_gid, "gid");
	DEFINE_STATIC_FIELD(ret, self, m_loginuid, "loginuid");
	// m_cap_permitted
	// m_cap_effective
	// m_cap_inheritable
	DEFINE_STATIC_FIELD(ret, self, m_exe_ino, "exe_ino");
	DEFINE_STATIC_FIELD(ret, self, m_exe_ino_ctime, "exe_ino_ctime");
	DEFINE_STATIC_FIELD(ret, self, m_exe_ino_mtime, "exe_ino_mtime");
	// m_exe_ino_ctime_duration_clone_ts
	// m_exe_ino_ctime_duration_pidns_start
	// m_vmsize_kb
	// m_vmrss_kb
	// m_vmswap_kb
	// m_pfmajor
	// m_pfminor
	DEFINE_STATIC_FIELD(ret, self, m_vtid, "vtid");
	DEFINE_STATIC_FIELD(ret, self, m_vpid, "vpid");
	DEFINE_STATIC_FIELD(ret, self, m_vpgid, "vpgid");
	DEFINE_STATIC_FIELD(ret, self, m_pgid, "pgid");
	DEFINE_STATIC_FIELD(ret, self, m_pidns_init_start_ts, "pidns_init_start_ts");
	DEFINE_STATIC_FIELD(ret, self, m_root, "root");
	DEFINE_STATIC_FIELD(ret, self, m_tty, "tty");
	// m_category
	// m_clone_ts
	// m_lastexec_ts
	// m_latency
	// Not DEFINE_STATIC_FIELD_READONLY: the member is a shared_ptr, not the
	// field's type.
	libsinsp::state::define_static_field<const libsinsp::state::base_table*>(
	        ret,
	        "file_descriptors",
	        [](const void* in, size_t) -> libsinsp::state::borrowed_state_data {
		        const auto* c = static_cast<const self*>(in);
		        const auto* t = static_cast<const libsinsp::state::base_table*>(c->get_fd_table());
		        return libsinsp::state::borrowed_state_data::from<
		                libsinsp::state::type_id_of<const libsinsp::state::base_table*>(),
		                const libsinsp::state::base_table*>(t);
	        },
	        READONLY_WRITER_LAMBDA("file_descriptors"),
	        true);
	libsinsp::state::define_static_field<std::string>(
	        ret,
	        "cwd",
	        [](const void* in, size_t) -> libsinsp::state::borrowed_state_data {
		        auto c = static_cast<const self*>(in);
		        return libsinsp::state::borrowed_state_data::from<SS_PLUGIN_ST_STRING, std::string>(
		                c->get_main_thread_or_self()->m_cwd);
	        },
	        READONLY_WRITER_LAMBDA("cwd"),
	        true);
	return ret;
}

void sinsp_threadinfo::init() {
	m_pid = (uint64_t)-1LL;
	m_sid = (uint64_t)-1LL;
	m_ptid = (uint64_t)-1LL;
	m_vpgid = (uint64_t)-1LL;
	m_pgid = (uint64_t)-1LL;
	m_uid = 0xffffffff;
	m_gid = 0xffffffff;
	m_loginuid = 0xffffffff;
	set_lastevent_data_validity(false);
	m_reaper_tid = -1;
	m_lastevent_type = -1;
	m_lastevent_ts = 0;
	m_prevevent_ts = 0;
	m_lastaccess_ts = 0;
	m_clone_ts = 0;
	m_lastexec_ts = 0;
	m_lastevent_category.m_category = EC_UNKNOWN;
	m_flags = PPM_CL_NAME_CHANGED;
	m_fdlimit = -1;
	m_vmsize_kb = 0;
	m_vmrss_kb = 0;
	m_vmswap_kb = 0;
	m_pfmajor = 0;
	m_pfminor = 0;
	m_vtid = -1;
	m_vpid = -1;
	m_pidns_init_start_ts = 0;
	m_lastevent_fd = 0;
	m_lastevent_data = NULL;
	m_removed = false;
	m_tty = 0;
	m_cap_inheritable = 0;
	m_cap_permitted = 0;
	m_cap_effective = 0;
	m_exe_ino = 0;
	m_exe_ino_ctime = 0;
	m_exe_ino_mtime = 0;
	m_exe_ino_ctime_duration_clone_ts = 0;
	m_exe_ino_ctime_duration_pidns_start = 0;
	m_filtered_out = false;
	m_exe_writable = false;
	m_exe_upper_layer = false;
	m_exe_lower_layer = false;
	m_exe_from_memfd = false;
}

sinsp_threadinfo::~sinsp_threadinfo() {
	if(m_lastevent_data) {
		free(m_lastevent_data);
	}
}

void sinsp_threadinfo::fix_sockets_coming_from_proc(const std::set<uint16_t>& ipv4_server_ports,
                                                    const bool resolve_hostname_and_port) {
	m_fdtable->loop([resolve_hostname_and_port, &ipv4_server_ports](int64_t fd, sinsp_fdinfo& fdi) {
		if(fdi.m_type != SCAP_FD_IPV4_SOCK) {
			return true;
		}

		auto& ipv4_tuple = fdi.m_sockinfo.m_ipv4info;
		auto& ipv4_tuple_fields = ipv4_tuple.m_fields;

		if(ipv4_server_ports.find(ipv4_tuple_fields.m_sport) == ipv4_server_ports.end()) {
			fdi.set_role_client();
			return true;
		}

		const uint32_t tip = ipv4_tuple_fields.m_sip;
		const uint16_t tport = ipv4_tuple_fields.m_sport;
		ipv4_tuple_fields.m_sip = ipv4_tuple_fields.m_dip;
		ipv4_tuple_fields.m_dip = tip;
		ipv4_tuple_fields.m_sport = ipv4_tuple_fields.m_dport;
		ipv4_tuple_fields.m_dport = tport;
		fdi.m_name = ipv4tuple_to_string(ipv4_tuple, resolve_hostname_and_port);
		fdi.set_role_server();
		return true;
	});
}

sinsp_fdinfo* sinsp_threadinfo::add_fd_from_scap(const scap_fdinfo& fdi,
                                                 const bool resolve_hostname_and_port) {
	auto newfdi = m_params->fdinfo_factory.create();

	newfdi->m_type = fdi.type;
	newfdi->m_openflags = 0;
	newfdi->m_type = fdi.type;
	newfdi->m_flags = sinsp_fdinfo::FLAGS_FROM_PROC;
	newfdi->m_ino = fdi.ino;
	newfdi->m_fd = fdi.fd;

	switch(newfdi->m_type) {
	case SCAP_FD_IPV4_SOCK:
		newfdi->m_sockinfo.m_ipv4info.m_fields.m_sip = fdi.info.ipv4info.sip;
		newfdi->m_sockinfo.m_ipv4info.m_fields.m_dip = fdi.info.ipv4info.dip;
		newfdi->m_sockinfo.m_ipv4info.m_fields.m_sport = fdi.info.ipv4info.sport;
		newfdi->m_sockinfo.m_ipv4info.m_fields.m_dport = fdi.info.ipv4info.dport;
		newfdi->m_sockinfo.m_ipv4info.m_fields.m_l4proto = fdi.info.ipv4info.l4proto;
		if(fdi.info.ipv4info.l4proto == SCAP_L4_TCP) {
			newfdi->m_flags |= sinsp_fdinfo::FLAGS_SOCKET_CONNECTED;
		}
		m_params->network_interfaces.update_fd(*newfdi);
		newfdi->m_name =
		        ipv4tuple_to_string(newfdi->m_sockinfo.m_ipv4info, resolve_hostname_and_port);
		break;
	case SCAP_FD_IPV4_SERVSOCK:
		newfdi->m_sockinfo.m_ipv4serverinfo.m_ip = fdi.info.ipv4serverinfo.ip;
		newfdi->m_sockinfo.m_ipv4serverinfo.m_port = fdi.info.ipv4serverinfo.port;
		newfdi->m_sockinfo.m_ipv4serverinfo.m_l4proto = fdi.info.ipv4serverinfo.l4proto;
		newfdi->m_name = ipv4serveraddr_to_string(newfdi->m_sockinfo.m_ipv4serverinfo,
		                                          resolve_hostname_and_port);
		break;
	case SCAP_FD_IPV6_SOCK:
		if(sinsp_utils::is_ipv4_mapped_ipv6((uint8_t*)&fdi.info.ipv6info.sip) &&
		   sinsp_utils::is_ipv4_mapped_ipv6((uint8_t*)&fdi.info.ipv6info.dip)) {
			//
			// This is an IPv4-mapped IPv6 addresses
			// (http://en.wikipedia.org/wiki/IPv6#IPv4-mapped_IPv6_addresses). Convert it into the
			// IPv4 representation.
			//
			newfdi->m_type = SCAP_FD_IPV4_SOCK;
			newfdi->m_sockinfo.m_ipv4info.m_fields.m_sip = fdi.info.ipv6info.sip[3];
			newfdi->m_sockinfo.m_ipv4info.m_fields.m_dip = fdi.info.ipv6info.dip[3];
			newfdi->m_sockinfo.m_ipv4info.m_fields.m_sport = fdi.info.ipv6info.sport;
			newfdi->m_sockinfo.m_ipv4info.m_fields.m_dport = fdi.info.ipv6info.dport;
			newfdi->m_sockinfo.m_ipv4info.m_fields.m_l4proto = fdi.info.ipv6info.l4proto;
			if(fdi.info.ipv6info.l4proto == SCAP_L4_TCP) {
				newfdi->m_flags |= sinsp_fdinfo::FLAGS_SOCKET_CONNECTED;
			}
			m_params->network_interfaces.update_fd(*newfdi);
			newfdi->m_name =
			        ipv4tuple_to_string(newfdi->m_sockinfo.m_ipv4info, resolve_hostname_and_port);
		} else {
			copy_ipv6_address(newfdi->m_sockinfo.m_ipv6info.m_fields.m_sip.m_b,
			                  fdi.info.ipv6info.sip);
			copy_ipv6_address(newfdi->m_sockinfo.m_ipv6info.m_fields.m_dip.m_b,
			                  fdi.info.ipv6info.dip);
			newfdi->m_sockinfo.m_ipv6info.m_fields.m_sport = fdi.info.ipv6info.sport;
			newfdi->m_sockinfo.m_ipv6info.m_fields.m_dport = fdi.info.ipv6info.dport;
			newfdi->m_sockinfo.m_ipv6info.m_fields.m_l4proto = fdi.info.ipv6info.l4proto;
			if(fdi.info.ipv6info.l4proto == SCAP_L4_TCP) {
				newfdi->m_flags |= sinsp_fdinfo::FLAGS_SOCKET_CONNECTED;
			}
			newfdi->m_name =
			        ipv6tuple_to_string(newfdi->m_sockinfo.m_ipv6info, resolve_hostname_and_port);
		}
		break;
	case SCAP_FD_IPV6_SERVSOCK:
		copy_ipv6_address(newfdi->m_sockinfo.m_ipv6serverinfo.m_ip.m_b, fdi.info.ipv6serverinfo.ip);
		newfdi->m_sockinfo.m_ipv6serverinfo.m_port = fdi.info.ipv6serverinfo.port;
		newfdi->m_sockinfo.m_ipv6serverinfo.m_l4proto = fdi.info.ipv6serverinfo.l4proto;
		newfdi->m_name = ipv6serveraddr_to_string(newfdi->m_sockinfo.m_ipv6serverinfo,
		                                          resolve_hostname_and_port);
		break;
	case SCAP_FD_UNIX_SOCK:
		newfdi->m_sockinfo.m_unixinfo.m_fields.m_source = fdi.info.unix_socket_info.source;
		newfdi->m_sockinfo.m_unixinfo.m_fields.m_dest = fdi.info.unix_socket_info.destination;
		newfdi->m_name = fdi.info.unix_socket_info.fname;
		if(newfdi->m_name.empty()) {
			newfdi->set_role_client();
		} else {
			newfdi->set_role_server();
		}
		break;
	case SCAP_FD_FILE_V2:
		newfdi->m_openflags = fdi.info.regularinfo.open_flags;
		newfdi->m_name = fdi.info.regularinfo.fname;
		newfdi->m_dev = fdi.info.regularinfo.dev;
		newfdi->m_mount_id = fdi.info.regularinfo.mount_id;
		break;
	case SCAP_FD_FIFO:
	case SCAP_FD_FILE:
	case SCAP_FD_DIRECTORY:
	case SCAP_FD_UNSUPPORTED:
	case SCAP_FD_SIGNALFD:
	case SCAP_FD_EVENTPOLL:
	case SCAP_FD_EVENT:
	case SCAP_FD_INOTIFY:
	case SCAP_FD_TIMERFD:
	case SCAP_FD_NETLINK:
	case SCAP_FD_BPF:
	case SCAP_FD_USERFAULTFD:
	case SCAP_FD_IOURING:
	case SCAP_FD_MEMFD:
	case SCAP_FD_PIDFD:
		newfdi->m_name = fdi.info.fname;
		break;
	default:
		ASSERT(false);
		return nullptr;
	}

	// Add the FD to the table and returns a pointer to it.
	return m_fdtable->add(fdi.fd, std::move(newfdi));
}

void sinsp_threadinfo::init(const scap_threadinfo& pinfo, const bool can_load_env_from_proc) {
	init(pinfo, can_load_env_from_proc, nullptr, nullptr, false);
}

void sinsp_threadinfo::init(const scap_threadinfo& pinfo,
                            const bool can_load_env_from_proc,
                            const std::shared_ptr<const cgroups_t>* shared_cgroups,
                            const std::shared_ptr<const procfs_command>* shared_command,
                            bool share_command_line) {
	init();

	m_tid = pinfo.tid;
	m_pid = pinfo.pid;
	m_ptid = pinfo.ptid;
	m_sid = pinfo.sid;
	m_vpgid = pinfo.vpgid;
	m_pgid = pinfo.pgid;

	m_comm = pinfo.comm;
	m_exe = pinfo.exe;
	/* The exepath is extracted from `/proc/pid/exe`. */
	set_exepath(std::string(pinfo.exepath));
	m_exe_writable = pinfo.exe_writable;
	m_exe_upper_layer = pinfo.exe_upper_layer;
	m_exe_lower_layer = pinfo.exe_lower_layer;
	m_exe_from_memfd = pinfo.exe_from_memfd;

	/* We cannot obtain the reaper_tid from a /proc scan */
	m_reaper_tid = -1;

	if(shared_command) {
		m_args.clear();
		m_shared_procfs_command = *shared_command;
		m_use_shared_command_line = share_command_line;
		if(share_command_line) {
			m_cmd_line.clear();
		} else {
			build_command_line(args());
		}
	} else {
		set_args(pinfo.args, pinfo.args_len);
	}
	if(is_main_thread()) {
		set_env(pinfo.env, pinfo.env_len, can_load_env_from_proc);
		update_cwd({pinfo.cwd});
	}
	m_flags |= pinfo.flags;
	m_flags |= PPM_CL_ACTIVE;  // Assume that all the threads coming from /proc are real, active
	                           // threads
	m_fdtable->clear();
	m_fdtable->set_tid(m_tid);
	m_fdlimit = pinfo.fdlimit;

	m_cap_permitted = pinfo.cap_permitted;
	m_cap_effective = pinfo.cap_effective;
	m_cap_inheritable = pinfo.cap_inheritable;

	m_exe_ino = pinfo.exe_ino;
	m_exe_ino_ctime = pinfo.exe_ino_ctime;
	m_exe_ino_mtime = pinfo.exe_ino_mtime;
	m_exe_ino_ctime_duration_clone_ts = pinfo.exe_ino_ctime_duration_clone_ts;
	m_exe_ino_ctime_duration_pidns_start = pinfo.exe_ino_ctime_duration_pidns_start;

	m_vmsize_kb = pinfo.vmsize_kb;
	m_vmrss_kb = pinfo.vmrss_kb;
	m_vmswap_kb = pinfo.vmswap_kb;
	m_pfmajor = pinfo.pfmajor;
	m_pfminor = pinfo.pfminor;
	m_vtid = pinfo.vtid;
	m_vpid = pinfo.vpid;
	m_pidns_init_start_ts = pinfo.pidns_init_start_ts;
	m_clone_ts = pinfo.clone_ts;
	m_lastexec_ts = 0;
	m_tty = pinfo.tty;

	if(shared_cgroups) {
		m_cgroups.clear();
		m_shared_procfs_cgroups = *shared_cgroups;
	} else {
		set_cgroups(pinfo.cgroups.path, pinfo.cgroups.len);
	}
	m_root = pinfo.root;

	m_gid = pinfo.gid;
	m_uid = pinfo.uid;
	m_loginuid = pinfo.loginuid;
}

const sinsp_threadinfo::cgroups_t& sinsp_threadinfo::cgroups() const {
	materialize_cgroups();
	return m_cgroups;
}

const sinsp_threadinfo::cgroups_t& sinsp_threadinfo::cgroups_view() const {
	return m_shared_procfs_cgroups ? *m_shared_procfs_cgroups : m_cgroups;
}

void sinsp_threadinfo::materialize_cgroups() const {
	if(m_shared_procfs_cgroups) {
		// The public accessor and writable subtable both refer to this thread's own vector.
		m_cgroups = *m_shared_procfs_cgroups;
		m_shared_procfs_cgroups.reset();
	}
}

void sinsp_threadinfo::procfs_metadata_cache::init(sinsp_threadinfo& thread,
                                                   const scap_threadinfo& pinfo,
                                                   bool can_load_env_from_proc) {
	const std::string_view raw_cgroups(pinfo.cgroups.path, pinfo.cgroups.len);
	const std::string_view raw_args(pinfo.args, pinfo.args_len);
	if(!m_seeded || m_pid != pinfo.pid) {
		thread.init(pinfo, can_load_env_from_proc);
		m_pid = pinfo.pid;
		m_seeded = true;
		m_has_matching_args = false;
		m_has_matching_cgroups = false;
		m_cgroups.reset();
		m_command.reset();
		m_raw_cgroups.assign(thread.m_cgroups.empty() ? std::string_view{} : raw_cgroups);
		m_raw_args.assign(thread.m_args.empty() ? std::string_view{} : raw_args);
		return;
	}

	// Keep the first thread private so execve can reuse the leader's storage. A lone
	// matching worker also stays private because there is no peer to share with.
	const bool same_cgroups = !m_raw_cgroups.empty() && raw_cgroups == m_raw_cgroups;
	const bool same_args = !m_raw_args.empty() && raw_args == m_raw_args;
	const bool use_shared_command = same_args && m_command;
	thread.init(pinfo,
	            can_load_env_from_proc,
	            same_cgroups && m_cgroups ? &m_cgroups : nullptr,
	            use_shared_command ? &m_command : nullptr,
	            use_shared_command && m_comm == pinfo.comm);
	if(same_cgroups && m_has_matching_cgroups && !m_cgroups && !thread.m_cgroups.empty()) {
		m_cgroups = std::make_shared<const cgroups_t>(std::move(thread.m_cgroups));
		thread.m_shared_procfs_cgroups = m_cgroups;
	}
	if(same_args && m_has_matching_args && !m_command && !thread.m_args.empty()) {
		m_comm = thread.m_comm;
		m_command = std::make_shared<const procfs_command>(
		        procfs_command{std::move(thread.m_args), std::move(thread.m_cmd_line)});
		thread.m_shared_procfs_command = m_command;
		thread.m_use_shared_command_line = true;
	}
	m_has_matching_cgroups |= same_cgroups;
	m_has_matching_args |= same_args;
}

std::string sinsp_threadinfo::get_comm() const {
	return m_comm;
}

std::string sinsp_threadinfo::get_exe() const {
	return m_exe;
}

std::string sinsp_threadinfo::get_exepath() const {
	return m_exepath;
}

void sinsp_threadinfo::set_args(const char* args, size_t len) {
	if(len > 0 && args[len - 1] == '\0') {
		len--;
	}

	if(len == 0) {
		m_args.clear();
		if(m_shared_procfs_command) {
			m_shared_procfs_command.reset();
			m_use_shared_command_line = false;
		}
		m_cmd_line = m_comm;
		return;
	}

	auto decoded = sinsp_split({args, len}, '\0');
	if(decoded.size() != decoded.capacity()) {
		// Avoid retaining unused slots from the temporary decoder.
		set_args(decoded);
		return;
	}

	m_args = std::move(decoded);
	if(m_shared_procfs_command) {
		replace_shared_command();
		return;
	}
	build_command_line(m_args);
}

void sinsp_threadinfo::set_args(const std::vector<std::string>& args) {
	m_args = args;
	if(m_shared_procfs_command) {
		replace_shared_command();
		return;
	}
	build_command_line(m_args);
}

void sinsp_threadinfo::set_args(std::vector<std::string>&& args) {
	if(!m_shared_procfs_command) {
		set_args(args);
		return;
	}

	m_args = std::move(args);
	replace_shared_command();
}

void sinsp_threadinfo::replace_shared_command() {
	if(m_use_shared_command_line && !m_comm.empty()) {
		size_t length = m_comm.size();
		for(const auto& arg : m_args) {
			length += 1 + arg.size();
		}
		m_cmd_line.reserve(length);
	}
	m_shared_procfs_command.reset();
	m_use_shared_command_line = false;
	build_command_line(m_args);
}

const std::vector<std::string>& sinsp_threadinfo::args() const {
	return m_shared_procfs_command ? m_shared_procfs_command->args : m_args;
}

void sinsp_threadinfo::materialize_args() const {
	if(m_shared_procfs_command) {
		m_args = m_shared_procfs_command->args;
		if(m_use_shared_command_line) {
			m_cmd_line = m_shared_procfs_command->command_line;
		}
		m_shared_procfs_command.reset();
	}
}

void sinsp_threadinfo::build_command_line(const std::vector<std::string>& args) {
	m_cmd_line = m_comm;
	if(!m_cmd_line.empty()) {
		for(const auto& arg : args) {
			m_cmd_line.push_back(' ');
			m_cmd_line += arg;
		}
	}
}

void sinsp_threadinfo::set_env(const char* const env, size_t len, const bool can_load_from_proc) {
	if(len == SCAP_MAX_ENV_SIZE && can_load_from_proc) {
		// the environment is possibly truncated, try to read from /proc
		// this may fail for short-lived processes
		if(set_env_from_proc()) {
			libsinsp_logger()->format(sinsp_logger::SEV_DEBUG,
			                          "Large environment for process %lu [%s], loaded from /proc",
			                          m_pid,
			                          m_comm.c_str());
			return;
		}

		libsinsp_logger()->format(sinsp_logger::SEV_INFO,
		                          "Failed to load environment for process %lu [%s] from /proc, "
		                          "using first %d bytes",
		                          m_pid,
		                          m_comm.c_str(),
		                          SCAP_MAX_ENV_SIZE);
	}

	if(len > 0 && env[len - 1] == '\0') {
		len--;
	}

	m_env = sinsp_split({env, len}, '\0');
}

bool sinsp_threadinfo::set_env_from_proc() {
	std::string environ_path =
	        std::string(scap_get_host_root()) + "/proc/" + std::to_string(m_pid) + "/environ";

	std::ifstream environment(environ_path);
	if(!environment) {
		// failed to read the environment from /proc, work with what we have
		return false;
	}

	m_env.clear();
	while(environment) {
		std::string env;
		getline(environment, env, '\0');
		if(!env.empty()) {
			m_env.emplace_back(env);
		}
	}

	return true;
}

const std::vector<std::string>& sinsp_threadinfo::get_env() {
	// Without a main thread, which should only happen during sinsp::scap_open() (see
	// sinsp::get_thread()), this thread's own copy is the safe fallback
	return get_main_thread_or_self()->m_env;
}

// Return value string for the exact environment variable name given
std::string sinsp_threadinfo::get_env(const std::string& name) {
	size_t nlen = name.length();
	for(const auto& env_var : get_env()) {
		if((env_var.length() > (nlen + 1)) && (env_var[nlen] == '=') &&
		   !env_var.compare(0, nlen, name)) {
			// Stripping spaces, not sure if we really should or need to
			size_t first = env_var.find_first_not_of(' ', nlen + 1);
			if(first == std::string::npos)
				return "";
			size_t last = env_var.find_last_not_of(' ');

			return env_var.substr(first, last - first + 1);
		}
	}

	return "";
}

std::string sinsp_threadinfo::concatenate_all_env() {
	const auto& all_env = get_env();
	if(all_env.size() == 0) {
		return "";
	}

	// Here we have at least one env so we can pop the last character at the end of the loop.
	std::string concatenate_env;
	for(const auto& env_var : all_env) {
		concatenate_env += env_var;
		concatenate_env += ' ';
	}
	concatenate_env.pop_back();
	return concatenate_env;
}

void sinsp_threadinfo::set_cgroups(const char* cgroups, size_t len) {
	if(len > 0 && cgroups[len - 1] == '\0') {
		len--;
	}

	set_cgroups(sinsp_split({cgroups, len}, '\0'));
}

void sinsp_threadinfo::set_cgroups(const std::vector<std::string>& cgroups) {
	cgroups_t tmp_cgroups;

	for(const auto& def : cgroups) {
		std::string::size_type eq_pos = def.find("=");
		if(eq_pos == std::string::npos) {
			return;
		}

		std::string subsys = def.substr(0, eq_pos);
		std::string cgroup = def.substr(eq_pos + 1);

		size_t pos = subsys.find("_cgroup");
		if(pos != std::string::npos) {
			subsys.erase(pos, sizeof("_cgroup") - 1);
		}

		if(subsys == "perf") {
			subsys = "perf_event";
		} else if(subsys == "mem") {
			subsys = "memory";
		} else if(subsys == "io") {
			// blkio has been renamed just `io`
			// in kernel space:
			// https://github.com/torvalds/linux/commit/c165b3e3c7bb68c2ed55a5ac2623f030d01d9567
			subsys = "blkio";
		}

		tmp_cgroups.emplace_back(subsys, cgroup);
	}

	m_cgroups = std::move(tmp_cgroups);
	if(m_shared_procfs_cgroups) {
		m_shared_procfs_cgroups.reset();
	}
}

void sinsp_threadinfo::set_cgroups(const cgroups_t& cgroups) {
	m_cgroups = cgroups;
	if(m_shared_procfs_cgroups) {
		m_shared_procfs_cgroups.reset();
	}
}

sinsp_fdinfo* sinsp_threadinfo::add_fd(int64_t fd, std::shared_ptr<sinsp_fdinfo>&& fdinfo) {
	sinsp_fdtable* fd_table_ptr = get_fd_table_mut();
	if(fd_table_ptr == NULL) {
		return NULL;
	}
	auto* res = fd_table_ptr->add(fd, std::move(fdinfo));

	//
	// Update the last event fd. It's needed by the filtering engine
	//
	m_lastevent_fd = fd;

	return res;
}

void sinsp_threadinfo::remove_fd(int64_t fd) {
	sinsp_fdtable* fd_table_ptr = get_fd_table_mut();
	if(fd_table_ptr == NULL) {
		return;
	}
	fd_table_ptr->erase(fd);
}

bool sinsp_threadinfo::loop_fds(sinsp_fdtable::fdtable_const_visitor_t visitor) {
	const sinsp_fdtable* fdt = get_fd_table();
	if(fdt == NULL) {
		return false;
	}

	return fdt->const_loop(visitor);
}

bool sinsp_threadinfo::is_bound_to_port(uint16_t number) const {
	const sinsp_fdtable* fdt = get_fd_table();
	if(fdt == NULL) {
		return false;
	}

	bool ret = false;
	fdt->const_loop([&](int64_t fd, const sinsp_fdinfo& fdi) {
		if(fdi.m_type == SCAP_FD_IPV4_SOCK) {
			if(fdi.m_sockinfo.m_ipv4info.m_fields.m_dport == number) {
				// set result and break out of the loop
				ret = true;
				return false;
			}
		} else if(fdi.m_type == SCAP_FD_IPV4_SERVSOCK) {
			if(fdi.m_sockinfo.m_ipv4serverinfo.m_port == number) {
				// set result and break out of the loop
				ret = true;
				return false;
			}
		}
		return true;
	});

	return ret;
}

bool sinsp_threadinfo::uses_client_port(uint16_t number) const {
	const sinsp_fdtable* fdt = get_fd_table();
	if(fdt == NULL) {
		return false;
	}

	bool ret = false;
	fdt->const_loop([&](int64_t fd, const sinsp_fdinfo& fdi) {
		if(fdi.m_type == SCAP_FD_IPV4_SOCK) {
			if(fdi.m_sockinfo.m_ipv4info.m_fields.m_sport == number) {
				// set result and break out of the loop
				ret = true;
				return false;
			}
		}
		return true;
	});

	return ret;
}

bool sinsp_threadinfo::is_lastevent_data_valid() const {
	return (m_lastevent_cpuid != (uint16_t)-1);
}

sinsp_threadinfo* sinsp_threadinfo::get_cwd_root() {
	if(!(m_flags & PPM_CL_CLONE_FS)) {
		return this;
	} else {
		return get_main_thread();
	}
}

std::string sinsp_threadinfo::get_cwd() {
	// Ideally we should use get_cwd_root()
	// but scap does not read CLONE_FS from /proc
	// Also glibc and muslc use always
	// CLONE_THREAD|CLONE_FS so let's use
	// get_main_thread() for now
	sinsp_threadinfo* tinfo = get_main_thread();

	if(tinfo) {
		return tinfo->m_cwd;
	} else {
		/// todo(@Andreagit97) not sure we want to return "./" it seems like a valid path
		return "./";
	}
}

void sinsp_threadinfo::update_cwd(std::string_view cwd) {
	sinsp_threadinfo* tinfo = get_main_thread();

	if(tinfo == nullptr) {
		return;
	}

	// Resolve against the directory we are about to overwrite -- the process's,
	// which is the main thread's -- and not against this thread's own copy of it.
	// Only the main thread keeps that copy up to date, so for a chdir with a
	// relative path from a secondary thread, m_cwd here is whatever the thread was
	// created with, usually empty, and the process's directory was replaced by the
	// relative path alone.
	tinfo->m_cwd = sinsp_utils::concatenate_paths(tinfo->m_cwd, cwd);

	if(tinfo->m_cwd.empty() || tinfo->m_cwd.back() != '/') {
		tinfo->m_cwd += '/';
	}
}

uint64_t sinsp_threadinfo::get_fd_usage_pct() {
	int64_t fdlimit = get_fd_limit();
	if(fdlimit > 0) {
		uint64_t fd_opencount = get_fdtable().size();
		ASSERT(fd_opencount <= (uint64_t)fdlimit);
		if(fd_opencount <= (uint64_t)fdlimit) {
			return (fd_opencount * 100) / fdlimit;
		} else {
			return 100;
		}
	} else {
		return 0;
	}
}

double sinsp_threadinfo::get_fd_usage_pct_d() {
	int64_t fdlimit = get_fd_limit();
	if(fdlimit > 0) {
		uint64_t fd_opencount = get_fdtable().size();
		ASSERT(fd_opencount <= (uint64_t)fdlimit);
		if(fd_opencount <= (uint64_t)fdlimit) {
			return ((double)fd_opencount * 100) / fdlimit;
		} else {
			return 100;
		}
	} else {
		return 0;
	}
}

uint64_t sinsp_threadinfo::get_fd_limit() {
	auto main_thread = get_main_thread();
	if(main_thread == nullptr) {
		return 0;
	}
	return main_thread->m_fdlimit;
}

const std::string& sinsp_threadinfo::get_cgroup(const std::string& subsys) const {
	static const std::string notfound = "/";

	for(const auto& it : cgroups()) {
		if(it.first == subsys) {
			return it.second;
		}
	}

	return notfound;
}

bool sinsp_threadinfo::get_cgroup(const std::string& subsys, std::string& cgroup) const {
	for(const auto& it : cgroups_view()) {
		if(it.first == subsys) {
			cgroup = it.second;
			return true;
		}
	}

	return false;
}

namespace {

/* Return the thread that a link to `tid` in the live `group` points to. This is that thread
 * while it is alive, or else the first live thread of the group. A dead thread keeps its children
 * until it is removed. If the group has no live thread, the link stays on the dead thread.
 */
sinsp_threadinfo* thread_in_group(const thread_group_info& group, int64_t tid) {
	sinsp_threadinfo* named = nullptr;
	sinsp_threadinfo* first_alive = nullptr;
	for(const auto& thread_weak : group.get_thread_list()) {
		/* Use only threads of this group, so that the next hop follows the link of this group */
		auto thread = thread_weak.borrow();
		if(thread == nullptr || thread->m_tginfo.get() != &group) {
			continue;
		}
		if(thread->m_tid == tid) {
			if(!thread->is_dead()) {
				return thread;
			}
			named = thread;
		} else if(first_alive == nullptr && !thread->is_dead()) {
			first_alive = thread;
		}
	}
	if(named != nullptr && !named->is_removed()) {
		return named;
	}
	if(first_alive != nullptr) {
		return first_alive;
	}
	return named;
}

/* Return where a link to `tid` in `group` points to. This is the group if it is alive, or else
 * its reaper, and so on through dead reapers. It is nullptr if a dead group has no reaper. Each
 * step follows a parent link, so the search ends.
 */
sinsp_threadinfo* resolve_parent(const thread_group_info* group, int64_t tid) {
	while(group != nullptr) {
		if(!group->is_dead()) {
			return thread_in_group(*group, tid);
		}
		tid = group->get_parent_tid();
		group = group->get_parent().get();
	}
	return nullptr;
}

}  // namespace

sinsp_threadinfo* sinsp_threadinfo::get_linked_parent() const {
	return resolve_parent(m_tginfo->get_parent().get(), m_tginfo->get_parent_tid());
}

int64_t sinsp_threadinfo::get_ptid() const {
	if(m_tginfo == nullptr) {
		return m_ptid;
	}
	if(m_tginfo->get_parent() == nullptr) {
		return m_tginfo->get_parent_tid();
	}
	auto parent = get_linked_parent();
	return parent != nullptr ? parent->m_tid : 0;
}

void sinsp_threadinfo::set_ptid(int64_t ptid) {
	if(m_tginfo != nullptr) {
		throw sinsp_exception("the ptid of a thread in the process tree is read-only");
	}
	m_ptid = ptid;
}

void sinsp_threadinfo::populate_cmdline(std::string& cmdline, const sinsp_threadinfo* tinfo) {
	const auto& cached = tinfo->m_shared_procfs_command && tinfo->m_use_shared_command_line
	                             ? tinfo->m_shared_procfs_command->command_line
	                             : tinfo->m_cmd_line;
	if(cached.empty()) {
		cmdline = tinfo->get_comm();
		for(const auto& arg : tinfo->args()) {
			cmdline += " ";
			cmdline += arg;
		}
	} else {
		cmdline = cached;
	}
}

void sinsp_threadinfo::populate_args(std::string& args, const sinsp_threadinfo* tinfo) {
	const auto& input = tinfo->args();
	uint32_t j;
	uint32_t nargs = (uint32_t)input.size();

	for(j = 0; j < nargs; j++) {
		args += input[j];
		if(j < nargs - 1) {
			args += ' ';
		}
	}
}

std::string sinsp_threadinfo::get_path_for_dir_fd(const int64_t dir_fd) {
	if(const auto* dir_fdinfo = get_fd(dir_fd); dir_fdinfo && !dir_fdinfo->m_name.empty()) {
		const auto& name = dir_fdinfo->m_name;
		return name.back() == '/' ? name : name + '/';
	}

	// Sad day; we don't have the directory in the tinfo's fd cache.
	// Must manually look it up so we can resolve filenames correctly.
#ifdef _WIN32
	return "";  // We will have to implement this for Windows.
#else
	char dir_fd_path[PATH_MAX + 1];  // +1 accounts for trailing '/' that will be added.
	// Pass `PATH_MAX` to leave room for '/'.
	size_t dir_fd_path_len = 0;
	if(scap_get_file_path(m_params->scap_plat,
	                      m_pid,
	                      dir_fd,
	                      dir_fd_path,
	                      PATH_MAX,
	                      &dir_fd_path_len,
	                      m_params->scap_plat_lasterr) != SCAP_SUCCESS) {
		libsinsp_logger()->format(sinsp_logger::SEV_INFO,
		                          "Unable to determine path for file descriptor %" PRId64
		                          " (pid: %" PRId64 "): %s",
		                          dir_fd,
		                          m_pid,
		                          m_params->scap_plat_lasterr);
		return "";
	}
	if(dir_fd_path_len > 0 && dir_fd_path[dir_fd_path_len - 1] != '/') {
		dir_fd_path[dir_fd_path_len] = '/';
		dir_fd_path_len++;  // +1 account for trailing '/'.
	}
	return {dir_fd_path, dir_fd_path_len};
#endif /* _WIN32 */
}

size_t sinsp_threadinfo::args_len() const {
	return strvec_len(args());
}

size_t sinsp_threadinfo::env_len() const {
	return strvec_len(m_env);
}

void sinsp_threadinfo::args_to_iovec(struct iovec** iov, int* iovcnt, std::string& rem) const {
	return strvec_to_iovec(args(), iov, iovcnt, rem);
}

void sinsp_threadinfo::env_to_iovec(struct iovec** iov, int* iovcnt, std::string& rem) const {
	return strvec_to_iovec(m_env, iov, iovcnt, rem);
}

// Set the provided iovec to the string in str, if it will fit. If it
// won't, copy the portion that will fit to rem and set the iovec to
// rem. Updates alen with the new total length and possibly sets rem
// to any truncated string.
void sinsp_threadinfo::add_to_iovec(const std::string& str,
                                    const bool include_trailing_null,
                                    struct iovec& iov,
                                    uint32_t& alen,
                                    std::string& rem) const {
	uint32_t len = str.size() + (include_trailing_null ? 1 : 0);
	const char* buf = str.c_str();

	if(len > alen) {
		// The entire string won't fit. Use rem to hold a
		// truncated copy
		rem = str.substr(0, alen - 1);
		buf = rem.c_str();
		len = alen;
	}

	iov.iov_base = (void*)buf;
	iov.iov_len = len;

	alen -= len;
}

// iov will be allocated and must be freed. rem is used to hold a
// possibly truncated final argument.
void sinsp_threadinfo::cgroups_to_iovec(struct iovec** iov,
                                        int* iovcnt,
                                        std::string& rem,
                                        const cgroups_t& cgroups) const {
	uint32_t alen = SCAP_MAX_ARGS_SIZE;
	static const std::string eq = "=";

	// We allocate an iovec big enough to hold all the cgroups and
	// intermediate '=' signs. Based on alen, we might not use all
	// of the iovec.
	*iov = (struct iovec*)malloc((3 * cgroups.size()) * sizeof(struct iovec));
	if(*iov == NULL) {
		throw sinsp_exception("memory allocation error in sinsp_threadinfo::cgroups_to_iovec.");
	}

	*iovcnt = 0;

	for(auto it = cgroups.begin(); it != cgroups.end() && alen > 0; ++it) {
		add_to_iovec(it->first, false, (*iov)[(*iovcnt)++], alen, rem);
		if(alen > 0) {
			add_to_iovec(eq, false, (*iov)[(*iovcnt)++], alen, rem);
		}

		if(alen > 0) {
			add_to_iovec(it->second, true, (*iov)[(*iovcnt)++], alen, rem);
		}
	}
}

size_t sinsp_threadinfo::strvec_len(const std::vector<std::string>& strs) const {
	size_t totlen = 0;

	for(auto& str : strs) {
		totlen += str.size();
		totlen++;  // Trailing NULL
	}

	return totlen;
}

// iov will be allocated and must be freed. rem is used to hold a
// possibly truncated final argument.
void sinsp_threadinfo::strvec_to_iovec(const std::vector<std::string>& strs,
                                       struct iovec** iov,
                                       int* iovcnt,
                                       std::string& rem) const {
	uint32_t alen = SCAP_MAX_ARGS_SIZE;

	// We allocate an iovec big enough to hold all the entries in
	// strs. Based on alen, we might not use all of the iovec.
	*iov = (struct iovec*)malloc(strs.size() * sizeof(struct iovec));
	if(*iov == NULL) {
		throw sinsp_exception("memory allocation error in sinsp_threadinfo::strvec_to_iovec.");
	}

	*iovcnt = 0;

	for(auto it = strs.begin(); it != strs.end() && alen > 0; ++it) {
		add_to_iovec(*it, true, (*iov)[(*iovcnt)++], alen, rem);
	}
}

void sinsp_threadinfo::set_exepath(std::string&& exepath) {
	constexpr char suffix[] = " (deleted)";
	constexpr size_t suffix_len = sizeof(suffix) - 1;  // Exclude null terminator

	m_exepath = exepath;
	if(m_exepath.size() > suffix_len &&
	   m_exepath.compare(m_exepath.size() - suffix_len, suffix_len, suffix) == 0) {
		m_exepath.resize(m_exepath.size() - suffix_len);
	}
}
