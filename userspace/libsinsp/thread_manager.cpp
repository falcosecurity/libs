// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2025 The Falco Authors.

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
#include <algorithm>
#include <cinttypes>
#include <unordered_set>
#include <vector>
#include <libscap/strl.h>
#include <libsinsp/sinsp.h>
#include <libsinsp/sinsp_int.h>
#include <libsinsp/sinsp_observer.h>
#include <libscap/scap-int.h>

extern sinsp_evttables g_infotables;

static void copy_ipv6_address(uint32_t (&dest)[4], const uint32_t (&src)[4]) {
	dest[0] = src[0];
	dest[1] = src[1];
	dest[2] = src[2];
	dest[3] = src[3];
}

static void fd_to_scap(scap_fdinfo& dst, const sinsp_fdinfo& src) {
	dst.type = src.m_type;
	dst.ino = src.m_ino;
	dst.fd = src.m_fd;

	switch(dst.type) {
	case SCAP_FD_IPV4_SOCK:
		dst.info.ipv4info.sip = src.m_sockinfo.m_ipv4info.m_fields.m_sip;
		dst.info.ipv4info.dip = src.m_sockinfo.m_ipv4info.m_fields.m_dip;
		dst.info.ipv4info.sport = src.m_sockinfo.m_ipv4info.m_fields.m_sport;
		dst.info.ipv4info.dport = src.m_sockinfo.m_ipv4info.m_fields.m_dport;
		dst.info.ipv4info.l4proto = src.m_sockinfo.m_ipv4info.m_fields.m_l4proto;
		break;
	case SCAP_FD_IPV4_SERVSOCK:
		dst.info.ipv4serverinfo.ip = src.m_sockinfo.m_ipv4serverinfo.m_ip;
		dst.info.ipv4serverinfo.port = src.m_sockinfo.m_ipv4serverinfo.m_port;
		dst.info.ipv4serverinfo.l4proto = src.m_sockinfo.m_ipv4serverinfo.m_l4proto;
		break;
	case SCAP_FD_IPV6_SOCK:
		copy_ipv6_address(dst.info.ipv6info.sip, src.m_sockinfo.m_ipv6info.m_fields.m_sip.m_b);
		copy_ipv6_address(dst.info.ipv6info.dip, src.m_sockinfo.m_ipv6info.m_fields.m_dip.m_b);
		dst.info.ipv6info.sport = src.m_sockinfo.m_ipv6info.m_fields.m_sport;
		dst.info.ipv6info.dport = src.m_sockinfo.m_ipv6info.m_fields.m_dport;
		dst.info.ipv6info.l4proto = src.m_sockinfo.m_ipv6info.m_fields.m_l4proto;
		break;
	case SCAP_FD_IPV6_SERVSOCK:
		copy_ipv6_address(dst.info.ipv6serverinfo.ip, src.m_sockinfo.m_ipv6serverinfo.m_ip.m_b);
		dst.info.ipv6serverinfo.port = src.m_sockinfo.m_ipv6serverinfo.m_port;
		dst.info.ipv6serverinfo.l4proto = src.m_sockinfo.m_ipv6serverinfo.m_l4proto;
		break;
	case SCAP_FD_UNIX_SOCK:
		dst.info.unix_socket_info.source = src.m_sockinfo.m_unixinfo.m_fields.m_source;
		dst.info.unix_socket_info.destination = src.m_sockinfo.m_unixinfo.m_fields.m_dest;
		strlcpy(dst.info.unix_socket_info.fname,
		        src.m_name.c_str(),
		        sizeof(dst.info.unix_socket_info.fname));
		break;
	case SCAP_FD_FILE_V2:
		dst.info.regularinfo.open_flags = src.m_openflags;
		strlcpy(dst.info.regularinfo.fname, src.m_name.c_str(), sizeof(dst.info.regularinfo.fname));
		dst.info.regularinfo.dev = src.m_dev;
		dst.info.regularinfo.mount_id = src.m_mount_id;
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
		strlcpy(dst.info.fname, src.m_name.c_str(), sizeof(dst.info.fname));
		break;
	default:
		ASSERT(false);
		break;
	}
}

static const auto s_threadinfo_static_fields = sinsp_threadinfo::get_static_fields();

sinsp_thread_manager::sinsp_thread_manager(
        const sinsp_threadinfo_factory& threadinfo_factory,
        sinsp_observer* const& observer,
        const timestamper& timestamper,
        const int64_t& sinsp_pid,
        const uint64_t& threads_purging_scan_time_ns,
        const uint64_t& thread_timeout_ns,
        const std::shared_ptr<sinsp_stats_v2>& sinsp_stats_v2,
        scap_platform* const& scap_platform,
        scap_t* const& scap_handle,
        const std::shared_ptr<libsinsp::state::dynamic_field_infos>& thread_manager_dyn_fields,
        const std::shared_ptr<libsinsp::state::dynamic_field_infos>& fdtable_dyn_fields):
        extensible_table{type_tag<sinsp_threadinfo>{},
                         s_thread_table_name,
                         &s_threadinfo_static_fields,
                         thread_manager_dyn_fields},
        m_threadinfo_factory{threadinfo_factory},
        m_observer{observer},
        m_timestamper{timestamper},
        m_sinsp_pid{sinsp_pid},
        m_threads_purging_scan_time_ns{threads_purging_scan_time_ns},
        m_thread_timeout_ns{thread_timeout_ns},
        m_sinsp_stats_v2{sinsp_stats_v2},
        m_scap_platform{scap_platform},
        m_scap_handle{scap_handle},
        m_fdtable_dyn_fields{fdtable_dyn_fields},
        m_max_thread_table_size(m_thread_table_default_size),
        m_last_proc_lookup_period_start(sinsp_utils::get_current_time_ns()) {
	clear();
}

void sinsp_thread_manager::clear() {
	m_threadtable.clear();
	m_thread_groups.clear();
	m_last_tid = -1;
	m_last_tinfo.reset();
	m_last_flush_time_ns = 0;
	m_purge_last_emerg_ns = 0;
	m_purge_last_drops = 0;
	m_purge_emerg_remaining = 0;
	m_purge_have_drop_sample = false;
	m_recently_exited_tids.fill({});
	m_recently_exited_write_idx = 0;
}

/* This is called on the table after the `/proc` scan */
void sinsp_thread_manager::create_thread_dependencies(
        const std::shared_ptr<sinsp_threadinfo>& tinfo) {
	/* This should never happen */
	if(tinfo == nullptr) {
		throw sinsp_exception(
		        "There is a NULL pointer in the thread table, this should never happen");
	}

	/* For invalid threads we do nothing.
	 * They won't have a valid parent or a valid thread group.
	 * We use them just to see which tid calls a syscall.
	 */
	if(tinfo->is_invalid()) {
		return;
	}

	/* This is a defensive check, it should never happen
	 * a thread that calls this method should never have a thread group info
	 */
	if(tinfo->m_tginfo != nullptr) {
		return;
	}

	bool reaper = false;
	/* reaper should be true if we are an init process for the init namespace or for an inner
	 * namespace */
	if(tinfo->m_pid == 1 || tinfo->m_vpid == 1) {
		reaper = true;
	}

	/* After the thread joins a group, get_ptid() reads the link of the group */
	const int64_t ptid = tinfo->get_ptid();

	/* A thread of a known process joins its group. The group already has its parent. */
	auto tginfo = get_thread_group_info(tinfo->m_pid);
	if(tginfo != nullptr) {
		tginfo->add_thread_to_group(tinfo, tinfo->is_main_thread());
		tinfo->m_tginfo = tginfo;
	} else {
		link_and_publish_group(tinfo,
		                       std::make_shared<thread_group_info>(tinfo->m_pid, reaper, tinfo),
		                       ptid);
	}

	/* A thread that is dead when it joins, like a leader that the `/proc` scan finds as a zombie,
	 * is in the group as a leader that exited: it does not count as alive, and it is removed.
	 */
	if(tinfo->is_dead()) {
		tinfo->m_tginfo->decrement_thread_count();
		tinfo->set_removed();
	}

	share_fd_table_of_group(*tinfo);
}

/* The main thread and the threads with PPM_CL_CLONE_FILES share one fd table. A thread without
 * the flag has a table of its own, which nobody adopts.
 *
 * Usually the main thread joins first, and the others adopt its table. The order can differ,
 * though: an on-demand `/proc` lookup can find a thread before its main thread, and a parent
 * link can join a thread of a group without its main thread before the thread that holds the
 * fds. So a thread that adopts a table moves the fds that it holds into that table.
 *
 * A refresh, like `refresh_proc_list()`, adds a known thread again while its old entry is still
 * in the thread table. A main thread then brings a fresh snapshot of the fds: it keeps its table,
 * and the threads that shared the table of the old entry move to it. The old table can hold fds
 * that closed since the last scan. A sharing thread that replaces its entry adopts the table of
 * another thread.
 *
 * A full refresh adds all the threads first and joins them to their groups at the end. Then the
 * old entries are gone, but a thread that exited without an event is still in the thread table,
 * with the old table. Nobody adopts the table of such a stale thread, and a main thread gives it
 * its fresh table.
 */
void sinsp_thread_manager::share_fd_table_of_group(sinsp_threadinfo& tinfo) {
	const bool main_thread = tinfo.is_main_thread();
	if(!main_thread && !(tinfo.m_flags & PPM_CL_CLONE_FILES)) {
		return;
	}

	const auto& replaced = m_threadtable.get_ref(tinfo.m_tid);
	const sinsp_threadinfo* const old_entry =
	        replaced != nullptr && replaced.get() != &tinfo && replaced->m_tginfo == tinfo.m_tginfo
	                ? replaced.get()
	                : nullptr;
	if(main_thread && old_entry != nullptr) {
		const std::shared_ptr<sinsp_fdtable> old_table = old_entry->get_fd_table_handle();
		for(const auto& thread : tinfo.m_tginfo->get_thread_list()) {
			auto member = thread.borrow();
			if(member != nullptr && member != &tinfo && member != old_entry &&
			   member->m_tginfo == tinfo.m_tginfo && member->get_fd_table_handle() == old_table) {
				member->adopt_fd_table(tinfo.get_fd_table_handle());
			}
		}
		// A zombie leader cannot serve the mount lookup of its fresh table: a live thread does.
		if(tinfo.is_dead()) {
			move_fd_table_lookup_off(tinfo);
		}
		return;
	}

	const auto is_stale = [&](const sinsp_threadinfo* thread) {
		return m_stale_threads != nullptr && m_stale_threads->count(thread) != 0;
	};
	for(const auto& thread : tinfo.m_tginfo->get_thread_list()) {
		/* Skip threads that have since left the group, or the thread table, and stale threads */
		auto owner = thread.borrow();
		if(owner == nullptr || owner == &tinfo || owner == old_entry ||
		   owner->m_tginfo != tinfo.m_tginfo ||
		   m_threadtable.get_ref(owner->m_tid).get() != owner || is_stale(owner)) {
			continue;
		}
		if(!owner->is_main_thread() && !(owner->m_flags & PPM_CL_CLONE_FILES)) {
			continue;
		}
		const auto& table = owner->get_fd_table_handle();
		if(table != tinfo.get_fd_table_handle()) {
			// The fds that the thread already has are fds of the process too.
			tinfo.get_fdtable().const_loop([&](int64_t fd, const sinsp_fdinfo& fdinfo) {
				if(table->find(fd) == nullptr) {
					table->add(fd, fdinfo.clone());
				}
				return true;
			});
		}
		tinfo.adopt_fd_table(table);
		// The table reads mount information through a thread that holds it. A zombie leader
		// cannot serve that.
		if(!tinfo.is_dead() && !is_live_holder_of(table->get_tid(), *table)) {
			table->set_tid(tinfo.m_tid);
		}
		break;
	}

	if(main_thread && m_stale_threads != nullptr) {
		for(const auto& thread : tinfo.m_tginfo->get_thread_list()) {
			auto member = thread.borrow();
			if(member != nullptr && is_stale(member) && member->m_tginfo == tinfo.m_tginfo &&
			   (member->m_flags & PPM_CL_CLONE_FILES)) {
				member->adopt_fd_table(tinfo.get_fd_table_handle());
			}
		}
	}
}

/* The entry keeps everything else, like its plugin fields and its place in its group. The scan
 * then reports the fds of the thread into its new table. A thread that shares again joins the
 * table of its group, as it does when it joins the group.
 */
void sinsp_thread_manager::rescan_files_sharing(sinsp_threadinfo& known,
                                                const sinsp_threadinfo& scanned) {
	if(known.is_main_thread() || known.m_tginfo == nullptr) {
		return;
	}
	move_fd_table_lookup_off(known);
	known.adopt_fd_table(scanned.get_fd_table_handle());
	known.m_flags = (known.m_flags & ~PPM_CL_CLONE_FILES) | (scanned.m_flags & PPM_CL_CLONE_FILES);
	share_fd_table_of_group(known);
}

bool sinsp_thread_manager::is_live_holder_of(int64_t tid, const sinsp_fdtable& table) {
	const auto& thread = m_threadtable.get_ref(tid);
	return thread != nullptr && !thread->is_dead() && thread->get_fd_table() == &table;
}

/* The table of `leaving` keeps reading mount information through a thread that still holds it */
void sinsp_thread_manager::move_fd_table_lookup_off(sinsp_threadinfo& leaving) {
	sinsp_fdtable& table = leaving.get_fdtable();
	if(table.get_tid() != static_cast<uint64_t>(leaving.m_tid)) {
		return;
	}
	for(const auto& thread : leaving.m_tginfo->get_thread_list()) {
		auto owner = thread.borrow();
		if(owner != nullptr && owner != &leaving && owner->m_tginfo == leaving.m_tginfo &&
		   is_live_holder_of(owner->m_tid, table)) {
			table.set_tid(owner->m_tid);
			return;
		}
	}
}

/* Log a parent link that the rank check refused. Only bad or missing data asks for one. */
static void log_refused_parent_link(const char* kind,
                                    const thread_group_info& group,
                                    const thread_group_info& parent,
                                    int64_t parent_tid) {
	libsinsp_logger()->format(sinsp_logger::SEV_DEBUG,
	                          "Refused a parent link: pid %" PRId64 " to %s tid %" PRId64
	                          " (pid %" PRId64 "), the rank of the %s, %" PRIu64
	                          ", is not below %" PRIu64,
	                          group.get_tgroup_pid(),
	                          kind,
	                          parent_tid,
	                          parent.get_tgroup_pid(),
	                          kind,
	                          parent.get_rank(),
	                          group.get_rank());
}

void sinsp_thread_manager::link_and_publish_group(const std::shared_ptr<sinsp_threadinfo>& tinfo,
                                                  const std::shared_ptr<thread_group_info>& tginfo,
                                                  const int64_t ptid) {
	const auto publish = [&] {
		set_thread_group_info(tinfo->m_pid, tginfo);
		tinfo->m_tginfo = tginfo;
	};

	/* Link the group before it is published. Nothing links to it yet, so the link cannot close
	 * a loop. In the `/proc` scan, the `ptid` is the `ppid`. If the parent is not in the table,
	 * the group keeps its tid, and update_parent_link() links it later. sinsp does not scan the
	 * parent from `/proc`, because that can start a recursion through all the parents. The init
	 * group has no parent.
	 */
	std::shared_ptr<sinsp_threadinfo> parent;
	if(tinfo->m_pid != 1) {
		parent = find_thread(ptid, true);
	}
	if(parent == nullptr || parent->is_invalid()) {
		tginfo->link_new(nullptr, ptid);
		publish();
		return;
	}
	if(parent->m_tginfo != nullptr) {
		if(!tginfo->link_new(parent->m_tginfo, parent->m_tid)) {
			log_refused_parent_link("parent", *tginfo, *parent->m_tginfo, parent->m_tid);
		}
		publish();
		return;
	}

	/* The `/proc` scan creates dependencies in table order, so the parent can have no group yet.
	 * Create that group first. A loop in the ppids can lead back here, so publish this group
	 * first, with a pending rank. The pending rank makes the link that closes the loop fail.
	 */
	tginfo->set_rank_pending();
	publish();
	create_thread_dependencies(parent);
	if(!tginfo->link_new(parent->m_tginfo, parent->m_tid)) {
		log_refused_parent_link("parent", *tginfo, *parent->m_tginfo, parent->m_tid);
	}
}

void sinsp_thread_manager::relink_group(thread_group_info& tginfo,
                                        const std::shared_ptr<sinsp_threadinfo>& parent,
                                        const int64_t ptid) {
	if(parent != nullptr && !parent->is_invalid() && parent->m_tginfo != nullptr) {
		if(tginfo.relink(parent->m_tginfo, parent->m_tid)) {
			return;
		}
		log_refused_parent_link("parent", tginfo, *parent->m_tginfo, parent->m_tid);
		tginfo.unlink(ptid);
		tginfo.set_link_refused();
		return;
	}
	tginfo.unlink(ptid);
}

void sinsp_thread_manager::update_parent_link(sinsp_threadinfo& tinfo) {
	thread_group_info* tginfo = tinfo.m_tginfo.get();
	if(tginfo == nullptr) {
		return;
	}
	link_past_dead_parents(tinfo);
	if(!tginfo->awaits_parent()) {
		return;
	}

	std::shared_ptr<sinsp_threadinfo> parent = find_thread(tginfo->get_parent_tid(), true);
	if(parent == nullptr || parent->is_invalid() || parent->m_tginfo == nullptr) {
		return;
	}
	relink_group(*tginfo, parent, tginfo->get_parent_tid());
	if(tginfo->get_parent() != nullptr) {
		libsinsp_logger()->format(sinsp_logger::SEV_DEBUG,
		                          "Late parent link: pid %" PRId64 " to parent tid %" PRId64
		                          " (pid %" PRId64 "), after it joined the thread table",
		                          tginfo->get_tgroup_pid(),
		                          parent->m_tid,
		                          parent->m_pid);
	}
}

void sinsp_thread_manager::link_past_dead_parents(sinsp_threadinfo& tinfo) {
	thread_group_info& tginfo = *tinfo.m_tginfo;
	const thread_group_info* const seen = tginfo.get_parent().get();
	if(seen == nullptr || !seen->is_dead()) {
		return;
	}
	/* The parent that a reader gets */
	sinsp_threadinfo* parent = tinfo.get_linked_parent();
	if(parent != nullptr && parent->m_tginfo != nullptr) {
		tginfo.skip_dead_parent(seen, parent->m_tginfo, parent->m_tid);
	}
}

const std::shared_ptr<sinsp_threadinfo>& sinsp_thread_manager::add_thread(
        std::unique_ptr<sinsp_threadinfo> threadinfo,
        const bool must_create_thread_dependencies) {
	/* We have no more space */
	if(m_threadtable.size() >= m_max_thread_table_size && threadinfo->m_pid != m_sinsp_pid) {
		if(m_sinsp_stats_v2 != nullptr) {
			// rate limit messages to avoid spamming the logs
			if(m_sinsp_stats_v2->m_n_drops_full_threadtable % m_max_thread_table_size == 0) {
				libsinsp_logger()->format(
				        sinsp_logger::SEV_INFO,
				        "Thread table full, dropping tid %lu (pid %lu, comm \"%s\")",
				        threadinfo->m_tid,
				        threadinfo->m_pid,
				        threadinfo->m_comm.c_str());
			}
			m_sinsp_stats_v2->m_n_drops_full_threadtable++;
		}

		return m_nullptr_tinfo_ret;
	}

	auto tinfo_shared_ptr = std::shared_ptr<sinsp_threadinfo>(std::move(threadinfo));

	if(must_create_thread_dependencies) {
		create_thread_dependencies(tinfo_shared_ptr);
	}

	if(tinfo_shared_ptr->get_fdtable().dynamic_fields() != m_fdtable_dyn_fields) {
		throw sinsp_exception(
		        "adding entry with incompatible dynamic defs to of file descriptor sub-table");
	}

	if(m_sinsp_stats_v2 != nullptr) {
		m_sinsp_stats_v2->m_n_added_threads++;
	}

	if(m_last_tid == tinfo_shared_ptr->m_tid) {
		m_last_tid = -1;
		m_last_tinfo.reset();
	}

	return m_threadtable.put(tinfo_shared_ptr);
}

/* Taken from `find_new_reaper` kernel function:
 *
 * When we die, we re-parent all our children, and try to:
 * 1. give them to another thread in our thread group, if such a member exists.
 * 2. give them to the first ancestor process which prctl'd itself as a
 *    child_subreaper for its children (like a service manager)
 * 3. give them to the init process (PID 1) in our pid namespace
 */
sinsp_threadinfo* sinsp_thread_manager::find_new_reaper(sinsp_threadinfo* tinfo) {
	if(tinfo == nullptr) {
		throw sinsp_exception("cannot call find_new_reaper() on a null tinfo");
	}

	/* First we check in our thread group for alive threads */
	if(tinfo->m_tginfo != nullptr && tinfo->m_tginfo->get_thread_count() > 0) {
		for(const auto& thread_weak : tinfo->m_tginfo->get_thread_list()) {
			if(thread_weak.expired()) {
				continue;
			}
			auto thread = thread_weak.borrow();
			if(!thread->is_dead() && thread != tinfo) {
				return thread;
			}
		}
	}

	/* This is a best-effort logic to detect loops.
	 * If a parent points to a thread that is a child of
	 * the current `tinfo` it is possible that we are not
	 * able to detect the loop and we assign the wrong reaper.
	 * By the way, this should never happen and this logic is here
	 * just to avoid infinite loops, is not here to guarantee 100%
	 * correctness.
	 * We should never have a self-loop but if we have it
	 * we break it and we return a `nullptr` as a reaper.
	 */
	std::unordered_set<int64_t> loop_detection_set{tinfo->m_tid};
	uint16_t prev_set_size = 1;

	auto parent_tinfo = get_parent_thread(*tinfo);
	while(parent_tinfo != nullptr) {
		prev_set_size = loop_detection_set.size();
		loop_detection_set.insert(parent_tinfo->m_tid);
		if(loop_detection_set.size() == prev_set_size) {
			/* loop detected */
			ASSERT(false);
			break;
		}

		/* The only possible case in which we break here is:
		 * - the parent is not in a namespace while the child yes
		 *
		 * WARNING: this is a best-effort check, in sinsp we have no knowledge of
		 * namespace level so it's possible that the parent is in a different namespace causing
		 * a container escape! We are not able to detect it with the actual info.
		 */
		if(parent_tinfo->is_in_pid_namespace() != tinfo->is_in_pid_namespace()) {
			break;
		}

		if(parent_tinfo->m_tginfo != nullptr && parent_tinfo->m_tginfo->is_reaper() &&
		   parent_tinfo->m_tginfo->get_thread_count() > 0) {
			for(const auto& thread_weak : parent_tinfo->m_tginfo->get_thread_list()) {
				if(thread_weak.expired()) {
					continue;
				}
				auto thread = thread_weak.borrow();
				if(!thread->is_dead()) {
					return thread;
				}
			}
		}
		parent_tinfo = get_parent_thread(*parent_tinfo);
	}

	return nullptr;
}

void sinsp_thread_manager::notify_process_fds_erased(sinsp_threadinfo& tinfo) const {
	// All this logic is intended to just call the `m_observer->on_erase_fd` callback, so just
	// returns if there is no observer.
	if(m_observer == nullptr) {
		return;
	}

	// No other thread holds this table any more.
	sinsp_fdtable* fd_table_ptr = tinfo.get_fd_table_mut();
	if(fd_table_ptr == nullptr) {
		return;
	}

	erase_fd_params eparams;
	eparams.m_remove_from_table = false;
	eparams.m_tinfo = &tinfo;

	// Iterate read-only: on_erase_fd only reads the entry unless it has a live
	// transaction to finalize, in which case it re-fetches a writable
	// copy-on-write copy itself. This avoids cloning an entire fd table — which
	// may be shared with other processes' tables via fork inheritance — every
	// time a process exits, just to notify and then destroy it (historically
	// the single largest source of cow detaches).
	//
	// The fd numbers are snapshotted up front because on_erase_fd's writable
	// re-fetch may detach the underlying map, which must not happen while the
	// table is being iterated.
	std::vector<int64_t> fds;
	fds.reserve(fd_table_ptr->size());
	fd_table_ptr->const_loop([&fds](int64_t fd, const sinsp_fdinfo&) {
		fds.push_back(fd);
		return true;
	});

	for(const int64_t fd : fds) {
		const sinsp_fdinfo* fdinfo = fd_table_ptr->find(fd);
		if(fdinfo == nullptr) {
			continue;
		}
		// The canceled fd should always be deleted immediately, so if it appears here it means we
		// have a problem. Note: it looks like that the canceled FD may appear here in case of high
		// drop, and we need to recover. This was an assertion failure, now removed.
		eparams.m_fd = fd;
		eparams.m_fdinfo = fdinfo;
		m_observer->on_erase_fd(&eparams);
	}
}

/* Whether a thread of the group of `tinfo`, other than `tinfo`, holds its fd table. Only the
 * threads in the thread table count: a removed thread can live on while someone holds it.
 */
bool sinsp_thread_manager::fd_table_held_by_another_thread(const sinsp_threadinfo& tinfo) {
	for(const auto& thread : tinfo.m_tginfo->get_thread_list()) {
		auto owner = thread.borrow();
		if(owner == nullptr || owner == &tinfo || owner->m_tginfo != tinfo.m_tginfo ||
		   m_threadtable.get_ref(owner->m_tid).get() != owner) {
			continue;
		}
		if(owner->get_fd_table() == tinfo.get_fd_table()) {
			return true;
		}
	}
	return false;
}

/* A group dies with `last_thread`. Report each distinct fd table of its threads once: the tables
 * of the last thread and of the threads still in the thread table, that is the main thread and
 * the dead threads that wait for their removal. Burial empties the thread list, so a later
 * removal from the dead group cannot tell which tables remain.
 */
void sinsp_thread_manager::notify_group_fds_erased(sinsp_threadinfo& last_thread) {
	std::unordered_set<const sinsp_fdtable*> seen{last_thread.get_fd_table()};
	notify_process_fds_erased(last_thread);
	for(const auto& thread : last_thread.m_tginfo->get_thread_list()) {
		auto owner = thread.borrow();
		if(owner == nullptr || owner == &last_thread || owner->m_tginfo != last_thread.m_tginfo ||
		   m_threadtable.get_ref(owner->m_tid).get() != owner) {
			continue;
		}
		if(seen.insert(owner->get_fd_table()).second) {
			notify_process_fds_erased(*owner);
		}
	}
}

void sinsp_thread_manager::remove_thread(int64_t tid) {
	auto thread_to_remove = m_threadtable.get_ref(tid);

	/* This should never happen but just to be sure. */
	if(thread_to_remove == nullptr) {
		if(m_sinsp_stats_v2 != nullptr) {
			m_sinsp_stats_v2->m_n_failed_thread_lookups++;
		}
		return;
	}

	/* [Remove invalid threads]
	 * All threads should have a m_tginfo apart from the invalid ones
	 * which don't have a group or children.
	 */
	if(thread_to_remove->is_invalid() || thread_to_remove->m_tginfo == nullptr) {
		m_threadtable.erase(tid);
		m_last_tid = -1;
		m_last_tinfo.reset();
		return;
	}

	/* [Mark the thread as dead]
	 * If didn't lose the PROC_EXIT event we have already done it
	 */
	if(!thread_to_remove->is_dead()) {
		/* we should decrement only if the thread is alive */
		thread_to_remove->m_tginfo->decrement_thread_count();
		thread_to_remove->set_dead();
	}

	/* [Hand over its children]
	 * The children keep their link to this thread. Readers go to the first live thread of the
	 * group (see `thread_in_group`). The main thread stays in the table while its group lives,
	 * so it is marked as removed.
	 */
	thread_to_remove->set_removed();
	move_fd_table_lookup_off(*thread_to_remove);

	/* [Remove main thread]
	 * We remove the main thread if there are no other threads in the group.
	 * A thread of a group that is already a tombstone was left in the table when the group died,
	 * without automatic purging. The pid may belong to a new process by now, so the removal of
	 * the thread removes only the thread itself.
	 */
	const bool group_dies = thread_to_remove->m_tginfo->get_thread_count() == 0 &&
	                        !thread_to_remove->m_tginfo->is_dead();
	if(group_dies) {
		notify_group_fds_erased(*thread_to_remove);

		/* The group stays as a tombstone while children link to it */
		bury_thread_group(*thread_to_remove);
		m_thread_groups.erase(thread_to_remove->m_pid);
		m_threadtable.erase(thread_to_remove->m_pid);
	}

	/* [Remove the current thread]
	 * We remove the current thread if it is not the main one.
	 * If we are the main thread and it's time to be removed, we are removed
	 * in the previous `if`.
	 */
	if(!thread_to_remove->is_main_thread()) {
		/* A thread with a table of its own takes the table with it. A group that died reported
		 * its tables.
		 */
		if(!thread_to_remove->m_tginfo->is_dead() &&
		   !fd_table_held_by_another_thread(*thread_to_remove)) {
			notify_process_fds_erased(*thread_to_remove);
		}
		m_threadtable.erase(tid);
	}

	/* Maybe we removed the thread info that was cached, we clear
	 * the cache just to be sure.
	 */
	m_last_tid = -1;
	m_last_tinfo.reset();
	if(m_sinsp_stats_v2 != nullptr) {
		m_sinsp_stats_v2->m_n_removed_threads++;
	}
}

/* Return the nearest live subreaper (or init) above the process of `tinfo`, in its pid
 * namespace, or nullptr. Every step goes down in rank, so the search ends.
 */
static sinsp_threadinfo* find_reaper_above(const sinsp_threadinfo& tinfo) {
	for(sinsp_threadinfo* ancestor = tinfo.get_linked_parent();
	    ancestor != nullptr && ancestor->m_tginfo != nullptr;
	    ancestor = ancestor->get_linked_parent()) {
		if(ancestor->is_in_pid_namespace() != tinfo.is_in_pid_namespace()) {
			return nullptr;
		}
		const auto& group = ancestor->m_tginfo;
		if(!group->is_reaper() || group->get_thread_count() == 0) {
			continue;
		}
		for(const auto& thread_ref : group->get_thread_list()) {
			/* A thread of the group itself, as in thread_in_group() */
			auto thread = thread_ref.borrow();
			if(thread != nullptr && thread->m_tginfo == group && !thread->is_dead()) {
				return thread;
			}
		}
	}
	return nullptr;
}

/* [Record the reaper]
 * Use the reaper that the kernel sent for the last thread, if it sent one (> 0) and we have it.
 * Otherwise, search for one, as the kernel does. The value is 0 when the kernel saw no children.
 * It is -1 when the kernel did not compute a reaper, for an old event, or for a lost exit. The
 * reaper is picked once, here: a subreaper that is set or cleared later changes nothing.
 */
void sinsp_thread_manager::bury_thread_group(sinsp_threadinfo& last_thread) {
	const auto& tginfo = last_thread.m_tginfo;
	sinsp_threadinfo* reaper_tinfo = nullptr;

	if(last_thread.m_reaper_tid > 0) {
		/* We should have the reaper thread in the table, but if we don't have
		 * it, we try to create it from /proc
		 */
		reaper_tinfo = get_thread(last_thread.m_reaper_tid).get();
	}

	if(reaper_tinfo != nullptr && !reaper_tinfo->is_invalid() &&
	   reaper_tinfo->m_tginfo != nullptr && reaper_tinfo->m_tginfo != tginfo) {
		/* The reaper is nearly always an ancestor, so it ranks lower. If not, our tree is wrong,
		 * for example because of a tid reused after a lost exit, or missing ancestry. Then the
		 * link is refused, and we search for a reaper.
		 */
		if(tginfo->link_reaper(reaper_tinfo->m_tginfo, reaper_tinfo->m_tid)) {
			/* If that thread group was not marked as a reaper we mark it now:
			 * - init process of a namespace.
			 * - process that called prctl on itself.
			 * Please note that in the kernel init processes are not marked with
			 * `is_child_subreaper` but here we don't make distinctions we mark reapers and sub
			 * reapers with the same flag.
			 */
			reaper_tinfo->m_tginfo->set_reaper(true);
			tginfo->set_dead();
			return;
		}
		log_refused_parent_link("reaper", *tginfo, *reaper_tinfo->m_tginfo, reaper_tinfo->m_tid);
	}

	/* The search goes up the parent links, so its result always ranks lower. If the kernel saw
	 * no children, nothing needs a reaper, and the exit does not search.
	 */
	reaper_tinfo = last_thread.m_reaper_tid != 0 ? find_reaper_above(last_thread) : nullptr;
	if(reaper_tinfo == nullptr ||
	   !tginfo->link_reaper(reaper_tinfo->m_tginfo, reaper_tinfo->m_tid)) {
		/* No reaper: the children of the tombstone have no parent */
		tginfo->unlink(0);
	}
	tginfo->set_dead();
}

void sinsp_thread_manager::fix_sockets_coming_from_proc(const bool resolve_hostname_and_port) {
	// Each table once: the threads of a process share one, and a second pass over a socket
	// would see its swapped ports.
	std::unordered_set<const sinsp_fdtable*> seen;
	m_threadtable.loop([&](sinsp_threadinfo& tinfo) {
		if(seen.insert(tinfo.get_fd_table()).second) {
			tinfo.fix_sockets_coming_from_proc(m_server_ports, resolve_hostname_and_port);
		}
		return true;
	});
}

void sinsp_thread_manager::deduplicate_fd_tables() {
	sinsp_fdtable::dedup_registry registry;
	// Each table once: the threads of a process share one.
	std::unordered_set<const sinsp_fdtable*> seen;
	m_threadtable.loop([&](sinsp_threadinfo& tinfo) {
		auto* fdtable = tinfo.get_fd_table_mut();
		if(fdtable != nullptr && seen.insert(fdtable).second) {
			fdtable->deduplicate_into(registry);
		}
		return true;
	});
}

void sinsp_thread_manager::clear_thread_pointers(sinsp_threadinfo& tinfo) {
	const sinsp_fdtable* fdt = tinfo.get_fd_table();
	if(fdt != NULL) {
		fdt->reset_cache();
	}
}

void sinsp_thread_manager::reset_child_dependencies() {
	m_threadtable.loop([&](sinsp_threadinfo& tinfo) {
		/* Little optimization: only the main thread cleans the thread group from expired threads.
		 * Downside: if the main thread is not present in the thread group because we lost it we
		 * don't clean the thread group from expired threads.
		 */
		if(tinfo.is_main_thread() && tinfo.m_tginfo != nullptr) {
			tinfo.m_tginfo->clean_expired_threads();
		}
		clear_thread_pointers(tinfo);
		return true;
	});
}

void sinsp_thread_manager::create_thread_dependencies_after_proc_scan() {
	// The first thread of a group keeps its fd table and the others adopt it, so the thread that
	// holds the fds goes first: the main thread, or, in a group without one, a thread with fds.
	// The thread table is not in tid order.
	enum class thread_class { main_thread, holds_fds, other };
	// A thread that is already in its group, and that the scan did not report, is stale: it
	// exited without an event. A nodriver scan keeps the entry of a known thread, so an entry in
	// a group can also be one that the scan found again.
	std::unordered_set<const sinsp_threadinfo*> stale_threads;
	m_threadtable.const_loop_shared_pointer([&](const std::shared_ptr<sinsp_threadinfo>& tinfo) {
		if(tinfo->m_tginfo != nullptr && m_scanned_tids.count(tinfo->m_tid) == 0) {
			stale_threads.insert(tinfo.get());
		}
		return true;
	});
	m_stale_threads = &stale_threads;
	struct reset_stale_threads {
		sinsp_thread_manager& m_manager;
		~reset_stale_threads() {
			m_manager.m_stale_threads = nullptr;
			m_manager.m_scanned_tids.clear();
		}
	} reset{*this};
	for(const thread_class pass :
	    {thread_class::main_thread, thread_class::holds_fds, thread_class::other}) {
		m_threadtable.const_loop_shared_pointer(
		        [&](const std::shared_ptr<sinsp_threadinfo>& tinfo) {
			        thread_class current_thread_class;
			        if(tinfo->is_main_thread()) {
				        current_thread_class = thread_class::main_thread;
			        } else if(tinfo->get_fdtable().size() != 0) {
				        current_thread_class = thread_class::holds_fds;
			        } else {
				        current_thread_class = thread_class::other;
			        }
			        if(current_thread_class == pass) {
				        create_thread_dependencies(tinfo);
			        }
			        return true;
		        });
	}
}

void sinsp_thread_manager::free_dump_fdinfos(std::vector<scap_fdinfo*>* fdinfos_to_free) {
	for(uint32_t j = 0; j < fdinfos_to_free->size(); j++) {
		free(fdinfos_to_free->at(j));
	}

	fdinfos_to_free->clear();
}

// NOTE: This does *not* populate any array-based fields (comm, exe,
// exepath, args, env, cwd, cgroups, root)
void sinsp_thread_manager::thread_to_scap(sinsp_threadinfo& tinfo, scap_threadinfo* sctinfo) {
	//
	// Fill in the thread data
	//

	// NOTE: This is doing a shallow copy of the strings from
	// tinfo, and is valid only as long as tinfo is valid.

	sctinfo->tid = tinfo.m_tid;
	sctinfo->pid = tinfo.m_pid;
	sctinfo->ptid = tinfo.get_ptid();
	sctinfo->sid = tinfo.m_sid;
	sctinfo->vpgid = tinfo.m_vpgid;
	sctinfo->pgid = tinfo.m_pgid;

	sctinfo->flags = tinfo.m_flags;
	sctinfo->fdlimit = tinfo.m_fdlimit;
	sctinfo->uid = tinfo.m_uid;
	sctinfo->gid = tinfo.m_gid;
	sctinfo->vmsize_kb = tinfo.m_vmsize_kb;
	sctinfo->vmrss_kb = tinfo.m_vmrss_kb;
	sctinfo->vmswap_kb = tinfo.m_vmswap_kb;
	sctinfo->pfmajor = tinfo.m_pfmajor;
	sctinfo->pfminor = tinfo.m_pfminor;
	sctinfo->vtid = tinfo.m_vtid;
	sctinfo->vpid = tinfo.m_vpid;
	sctinfo->fdlist = NULL;
	sctinfo->loginuid = tinfo.m_loginuid;
	sctinfo->pidns_init_start_ts = tinfo.m_pidns_init_start_ts;
	sctinfo->tty = tinfo.m_tty;
	sctinfo->cap_inheritable = tinfo.m_cap_inheritable;
	sctinfo->cap_permitted = tinfo.m_cap_permitted;
	sctinfo->cap_effective = tinfo.m_cap_effective;
	sctinfo->exe_writable = tinfo.m_exe_writable;
	sctinfo->exe_upper_layer = tinfo.m_exe_upper_layer;
	sctinfo->exe_lower_layer = tinfo.m_exe_lower_layer;
	sctinfo->exe_from_memfd = tinfo.m_exe_from_memfd;
	sctinfo->exe_ino = tinfo.m_exe_ino;
	sctinfo->exe_ino_ctime = tinfo.m_exe_ino_ctime;
	sctinfo->exe_ino_mtime = tinfo.m_exe_ino_mtime;
	sctinfo->filtered_out = tinfo.m_filtered_out;
}

sinsp_fdinfo* sinsp_thread_manager::add_thread_fd_from_scap(sinsp_threadinfo& tinfo,
                                                            const scap_fdinfo& fdinfo,
                                                            const bool resolve_hostname_and_port) {
	const auto newfdinfo = tinfo.add_fd_from_scap(fdinfo, resolve_hostname_and_port);
	if(!newfdinfo) {
		return nullptr;
	}

	// We keep note of all the host bound server ports. We'll need them later when patching
	// connections direction.
	uint16_t server_port;
	switch(newfdinfo->m_type) {
	case SCAP_FD_IPV4_SERVSOCK:
		server_port = newfdinfo->m_sockinfo.m_ipv4serverinfo.m_port;
		break;
	case SCAP_FD_IPV6_SERVSOCK:
		server_port = newfdinfo->m_sockinfo.m_ipv6serverinfo.m_port;
		break;
	default:
		return newfdinfo;
	}

	m_server_ports.insert(server_port);
	return newfdinfo;
}

void sinsp_thread_manager::maybe_log_max_lookup(int64_t tid, bool scan_sockets, uint64_t period) {
	if(m_proc_lookup_period) {
		if(m_n_proc_lookups == m_max_n_proc_lookups) {
			libsinsp_logger()->format(sinsp_logger::SEV_DEBUG,
			                          "Reached max process lookup number (%d)"
			                          " in the last %" PRIu64 "ms, duration=%" PRIu64 "ms",
			                          m_n_proc_lookups,
			                          period / 1000000,
			                          m_n_proc_lookups_duration_ns / 1000000);
		}
		if(scan_sockets && m_n_proc_lookups == m_max_n_proc_socket_lookups) {
			libsinsp_logger()->format(sinsp_logger::SEV_DEBUG,
			                          "Reached max socket lookup number (%d)"
			                          " in the last %" PRIu64 "ms, tid=%" PRIu64
			                          ", duration=%" PRIu64 "ms",
			                          m_n_proc_lookups,
			                          period / 1000000,
			                          tid,
			                          m_n_proc_lookups_duration_ns / 1000000);
		}
	} else {
		if(m_n_proc_lookups == m_max_n_proc_lookups) {
			libsinsp_logger()->format(sinsp_logger::SEV_DEBUG,
			                          "Reached max process lookup number (%d)"
			                          ", duration=%" PRIu64 "ms",
			                          m_n_proc_lookups,
			                          m_n_proc_lookups_duration_ns / 1000000);
		}
		if(scan_sockets && m_n_proc_lookups == m_max_n_proc_socket_lookups) {
			libsinsp_logger()->format(sinsp_logger::SEV_DEBUG,
			                          "Reached max socket lookup number (%d), tid=%" PRIu64
			                          ", duration=%" PRIu64 "ms",
			                          m_n_proc_lookups,
			                          tid,
			                          m_n_proc_lookups_duration_ns / 1000000);
		}
	}
}

void sinsp_thread_manager::traverse_parent_state(sinsp_threadinfo& tinfo, visitor_func_t& visitor) {
	// Every step goes up a parent link, and the parent links have no cycle (see
	// `thread_group_info`).
	ASSERT(tinfo.m_tginfo == nullptr || tinfo.m_tginfo->chain_ends());
	for(sinsp_threadinfo* parent = get_parent_thread(tinfo);
	    parent != nullptr && parent->m_tid != -1 && visitor(parent);
	    parent = get_parent_thread(*parent)) {
	}
}

sinsp_threadinfo* sinsp_thread_manager::get_oldest_matching_ancestor(
        sinsp_threadinfo* tinfo,
        const std::function<int64_t(sinsp_threadinfo*)>& get_thread_id,
        bool is_virtual_id) {
	int64_t id = get_thread_id(tinfo);
	if(id == -1) {
		// the id is not set
		return nullptr;
	}

	// If we are using a non virtual id or if the id is virtual but we are in the init namespace we
	// can access the thread table directly!
	// if is_virtual_id == false we don't care about the namespace in which we are
	sinsp_threadinfo* leader = nullptr;
	if(!is_virtual_id || !tinfo->is_in_pid_namespace()) {
		leader = find_thread(id, true).get();
		if(leader != nullptr) {
			return leader;
		}
	}

	// If we are in a pid_namespace we cannot use directly m_sid to access the table
	// since it could be related to a pid namespace.
	visitor_func_t visitor = [id, &leader, get_thread_id](sinsp_threadinfo* pt) {
		if(get_thread_id(pt) != id) {
			return false;
		}
		leader = pt;
		return true;
	};

	traverse_parent_state(*tinfo, visitor);
	return leader;
}

std::string sinsp_thread_manager::get_ancestor_field_as_string(
        sinsp_threadinfo* tinfo,
        const std::function<int64_t(sinsp_threadinfo*)>& get_thread_id,
        const std::function<std::string(sinsp_threadinfo*)>& get_field_str,
        bool is_virtual_id) {
	auto ancestor = get_oldest_matching_ancestor(tinfo, get_thread_id, is_virtual_id);
	if(ancestor) {
		return get_field_str(ancestor);
	}
	return "";
}

void sinsp_thread_manager::dump_threads_to_file(scap_dumper_t* dumper) {
	if(m_threadtable.size() == 0) {
		return;
	}

	scap_dumper_t* proclist_dumper = scap_write_proclist_begin();
	if(proclist_dumper == nullptr) {
		throw sinsp_exception("Failed to create proclist dumper");
	}

	uint32_t totlen = 0;
	m_threadtable.loop([&](sinsp_threadinfo& tinfo) {
		if(tinfo.m_filtered_out) {
			return true;
		}

		scap_threadinfo sctinfo{};
		struct iovec *args_iov, *envs_iov, *cgroups_iov;
		int argscnt, envscnt, cgroupscnt;
		std::string argsrem, envsrem, cgroupsrem;
		uint32_t entrylen = 0;
		const auto& cg = tinfo.cgroups();

		memset(&sctinfo, 0, sizeof(scap_threadinfo));

		thread_to_scap(tinfo, &sctinfo);
		tinfo.args_to_iovec(&args_iov, &argscnt, argsrem);
		tinfo.env_to_iovec(&envs_iov, &envscnt, envsrem);
		tinfo.cgroups_to_iovec(&cgroups_iov, &cgroupscnt, cgroupsrem, cg);

		if(scap_write_proclist_entry_bufs(proclist_dumper,
		                                  &sctinfo,
		                                  &entrylen,
		                                  tinfo.m_comm.c_str(),
		                                  tinfo.m_exe.c_str(),
		                                  tinfo.m_exepath.c_str(),
		                                  args_iov,
		                                  argscnt,
		                                  envs_iov,
		                                  envscnt,
		                                  (tinfo.get_cwd() == "" ? "/" : tinfo.get_cwd().c_str()),
		                                  cgroups_iov,
		                                  cgroupscnt,
		                                  tinfo.m_root.c_str()) != SCAP_SUCCESS) {
			sinsp_exception exc(scap_dump_getlasterr(proclist_dumper));
			scap_dump_close(proclist_dumper);
			throw exc;
		}

		totlen += entrylen;

		free(args_iov);
		free(envs_iov);
		free(cgroups_iov);

		return true;
	});

	if(scap_write_proclist_end(dumper, proclist_dumper, totlen) != SCAP_SUCCESS) {
		throw sinsp_exception(scap_dump_getlasterr(dumper));
	}

	//
	// Dump the FDs
	//

	// Each fd table once. The main thread holds the table of its process, because the replay
	// gives the table of the main thread to the threads that share it.
	std::unordered_set<const sinsp_fdtable*> dumped_tables;
	m_threadtable.loop([&](sinsp_threadinfo& tinfo) {
		if(tinfo.m_filtered_out) {
			return true;
		}

		scap_threadinfo sctinfo{};

		memset(&sctinfo, 0, sizeof(scap_threadinfo));

		// Note: as scap_fd_add/scap_write_proc_fds do not use
		// any of the array-based fields like comm, etc. a
		// shallow copy is safe
		thread_to_scap(tinfo, &sctinfo);

		const sinsp_fdtable* fd_table_ptr = tinfo.get_fd_table();
		if(fd_table_ptr == NULL) {
			return false;
		}
		const sinsp_threadinfo* main_thread = tinfo.get_main_thread();
		const bool dumped_with_main_thread = !tinfo.is_main_thread() && main_thread != nullptr &&
		                                     !main_thread->m_filtered_out &&
		                                     main_thread->get_fd_table() == fd_table_ptr;
		if(!dumped_with_main_thread && dumped_tables.insert(fd_table_ptr).second) {
			//
			// Add the FDs
			//

			bool should_exit = false;
			fd_table_ptr->const_loop([&](int64_t fd, const sinsp_fdinfo& info) {
				//
				// Allocate the scap fd info
				//
				scap_fdinfo* scfdinfo = (scap_fdinfo*)malloc(sizeof(scap_fdinfo));
				if(scfdinfo == NULL) {
					scap_fd_free_proc_fd_table(&sctinfo);
					should_exit = true;
					return false;
				}

				//
				// Populate the fd info
				//
				fd_to_scap(*scfdinfo, info);

				//
				// Add the new fd to the scap table.
				//
				if(scap_fd_add(&sctinfo, scfdinfo) != SCAP_SUCCESS) {
					scap_fd_free_proc_fd_table(&sctinfo);
					throw sinsp_exception("Failed to add fd to hash table");
				}

				return true;
			});

			if(should_exit) {
				return false;
			}
		}

		//
		// Dump the thread to disk
		//
		if(scap_write_proc_fds(dumper, &sctinfo) != SCAP_SUCCESS) {
			throw sinsp_exception(
			        "error calling scap_write_proc_fds in "
			        "sinsp_thread_manager::dump_threads_to_file (" +
			        std::string(scap_dump_getlasterr(dumper)) + ")");
		}

		scap_fd_free_proc_fd_table(&sctinfo);
		return true;
	});
}

const threadinfo_map_t::ptr_t& sinsp_thread_manager::get_thread(const int64_t tid,
                                                                const bool lookup_only,
                                                                const bool main_thread) {
	const auto& sinsp_proc = find_thread(tid, lookup_only);

	if(!sinsp_proc && (m_threadtable.size() < m_max_thread_table_size || tid == m_sinsp_pid)) {
		// Certain code paths can lead to this point from scap_open() (incomplete example:
		// scap_proc_scan_proc_dir() -> resolve_container() -> get_env()). Adding a
		// defensive check here to protect both, callers of get_env and get_thread.
		if(!m_scap_handle) {
			libsinsp_logger()->format(sinsp_logger::SEV_INFO,
			                          "%s: Unable to complete for tid=%" PRIu64
			                          ": sinsp::scap_t* is uninitialized",
			                          __func__,
			                          tid);
			return m_nullptr_tinfo_ret;
		}

		bool thread_fetched = false;

		if(main_thread) {
			m_n_main_thread_lookups++;
		}

		if(m_max_n_proc_lookups < 0 || m_n_proc_lookups < m_max_n_proc_lookups) {
			bool scan_sockets = false;
			if(m_max_n_proc_socket_lookups < 0 || m_n_proc_lookups < m_max_n_proc_socket_lookups) {
				scan_sockets = true;
			}

			const uint64_t ts_start = sinsp_utils::get_current_time_ns();
			thread_fetched = scap_proc_get(m_scap_platform, tid, scan_sockets) == SCAP_SUCCESS;
			const uint64_t ts_end = sinsp_utils::get_current_time_ns();

			m_n_proc_lookups_duration_ns += (ts_end - ts_start);
			m_n_proc_lookups++;

			const uint64_t actual_proc_lookup_period = (ts_end - m_last_proc_lookup_period_start);

			maybe_log_max_lookup(tid, scan_sockets, actual_proc_lookup_period);

			if(m_proc_lookup_period && actual_proc_lookup_period >= m_proc_lookup_period) {
				reset_thread_counters();
				m_last_proc_lookup_period_start = ts_end;
			}
		}

		// Add a fake entry to avoid a continuous lookup.
		if(!thread_fetched) {
			auto fake_tinfo = m_threadinfo_factory.create();
			fake_tinfo->m_tid = tid;
			fake_tinfo->m_pid = -1;
			fake_tinfo->set_ptid(-1);
			fake_tinfo->m_reaper_tid = -1;
			fake_tinfo->m_comm = "<NA>";
			fake_tinfo->m_exe = "<NA>";
			fake_tinfo->m_uid = 0xffffffff;
			fake_tinfo->m_gid = 0xffffffff;
			fake_tinfo->m_loginuid = 0xffffffff;
			add_thread(std::move(fake_tinfo), true);
		}

		return find_thread(tid, lookup_only);
	}

	return sinsp_proc;
}

/* `lookup_only==true` means that we don't fill the `m_last_tinfo` field */
const threadinfo_map_t::ptr_t& sinsp_thread_manager::find_thread(int64_t tid, bool lookup_only) {
	//
	// Try looking up in our simple cache
	//
	if(m_last_tid >= 0 && tid == m_last_tid && m_last_tinfo) {
		if(m_sinsp_stats_v2 != nullptr) {
			m_sinsp_stats_v2->m_n_cached_thread_lookups++;
		}
		// This allows us to avoid performing an actual timestamp lookup
		// for something that may not need to be precise
		m_last_tinfo->m_lastaccess_ts = m_timestamper.get_cached_ts();
		return m_last_tinfo;
	}

	//
	// Caching failed, do a real lookup
	//
	const auto& thr = m_threadtable.get_ref(tid);

	if(thr) {
		if(m_sinsp_stats_v2 != nullptr) {
			m_sinsp_stats_v2->m_n_noncached_thread_lookups++;
		}
		if(!lookup_only) {
			m_last_tid = tid;
			m_last_tinfo = thr;
			thr->m_lastaccess_ts = m_timestamper.get_cached_ts();
		}
		return thr;
	} else {
		if(m_sinsp_stats_v2 != nullptr) {
			m_sinsp_stats_v2->m_n_failed_thread_lookups++;
		}

		return m_nullptr_tinfo_ret;
	}
}

sinsp_threadinfo* sinsp_thread_manager::get_parent_thread(const sinsp_threadinfo& tinfo) {
	/* A thread out of the process tree has no parent to follow. */
	if(tinfo.m_tginfo == nullptr) {
		return nullptr;
	}

	return tinfo.get_linked_parent();
}

sinsp_threadinfo* sinsp_thread_manager::get_ancestor_process(sinsp_threadinfo& tinfo, uint32_t n) {
	sinsp_threadinfo* mt = tinfo.get_main_thread_or_self();

	for(uint32_t i = 0; i < n; i++) {
		mt = get_parent_thread(*mt);
		if(mt == nullptr) {
			return nullptr;
		}
		mt = mt->get_main_thread_or_self();
	}

	return mt;
}

void sinsp_thread_manager::set_max_thread_table_size(uint32_t value) {
	m_max_thread_table_size = value;
}

static constexpr uint64_t make_key(uint64_t ptid, uint64_t tid) {
	constexpr uint64_t mask32 = 0xFFFFFFFFULL;
	return ((ptid & mask32) << 32) | (tid & mask32);
}

void sinsp_thread_manager::record_recently_exited(int64_t tid, int64_t ptid, uint64_t ts) {
	m_recently_exited_tids[m_recently_exited_write_idx] = {make_key(ptid, tid), ts};
	m_recently_exited_write_idx = (m_recently_exited_write_idx + 1) % RECENTLY_EXITED_RING_SIZE;
}

bool sinsp_thread_manager::has_recently_exited(int64_t tid, int64_t ptid, uint64_t ts) const {
	/* Only match entries within a 2-second window to avoid false positives
	 * from TID recycling. This matches CLONE_STALE_TIME_NS used elsewhere
	 * in the clone parsers. The composite (ptid, tid) key provides a second
	 * layer of protection: both TIDs would need to be recycled simultaneously
	 * for a false positive to occur.
	 */
	static constexpr uint64_t MAX_AGE_NS = 2ULL * 1000000000ULL;
	const uint64_t key = make_key(ptid, tid);
	for(size_t i = 0; i < RECENTLY_EXITED_RING_SIZE; i++) {
		if(m_recently_exited_tids[i].key == key && ts >= m_recently_exited_tids[i].ts &&
		   (ts - m_recently_exited_tids[i].ts) < MAX_AGE_NS) {
			return true;
		}
	}
	return false;
}

std::unique_ptr<libsinsp::state::table_entry> sinsp_thread_manager::new_entry() const {
	return m_threadinfo_factory.create();
}
