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

#pragma once

#include <array>
#include <functional>
#include <memory>
#include <set>
#include <unordered_set>

#include <libscap/scap_savefile_api.h>
#include <libsinsp/fdtable.h>
#include <libsinsp/state/table.h>
#include <libsinsp/event.h>
#include <libsinsp/plugin.h>
#include <libsinsp/threadinfo.h>
#include <libsinsp/thread_group_info.h>
#include <libsinsp/sinsp_threadinfo_factory.h>
#include <libsinsp/timestamper.h>

class sinsp_observer;

/* Thresholds for the drop-triggered purge: PROC_EXIT drops alone on engines
 * that classify per event type, every dropped event otherwise -- hence the
 * higher bar. */
#define PURGE_DROP_THRESHOLD 1000
#define PURGE_DROP_THRESHOLD_TOTAL 10000
/* Scan interval, and the timeout it scans with: an entry gone from /proc is
 * garbage now. */
#define PURGE_EMERG_SCAN_NS (30 * ONE_SECOND_IN_NS)
#define PURGE_EMERG_TIMEOUT_NS 0
#define PURGE_EMERG_BURST 5

///////////////////////////////////////////////////////////////////////////////
// This class manages the thread table
///////////////////////////////////////////////////////////////////////////////
class SINSP_PUBLIC sinsp_thread_manager : public libsinsp::state::extensible_table<int64_t>,
                                          public libsinsp::state::sinsp_table_owner {
public:
	sinsp_thread_manager(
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
	        const std::shared_ptr<libsinsp::state::dynamic_field_infos>& fdtable_dyn_fields);
	void clear();

	const threadinfo_map_t::ptr_t& add_thread(std::unique_ptr<sinsp_threadinfo> threadinfo,
	                                          bool must_create_thread_dependencies);

	sinsp_threadinfo* find_new_reaper(sinsp_threadinfo*);
	void remove_thread(int64_t tid);

	/*!
	  \brief Record a TID that was removed due to a procexit event.
	  This is used to prevent the caller's clone exit handler from
	  re-adding a child that has already exited.

	  \param tid the thread ID being removed.
	  \param ptid the parent thread ID of the removed thread.
	  \param ts the event timestamp of the removal.
	*/
	void record_recently_exited(int64_t tid, int64_t ptid, uint64_t ts);

	/*!
	  \brief Check if a TID was recently removed due to a procexit event.
	  Uses a composite (ptid, tid) key to avoid false positives from TID
	  recycling. Only matches entries recorded within the last 2 seconds.

	  \param tid the thread ID to check.
	  \param ptid the expected parent thread ID of the child.
	  \param ts the current event timestamp.
	*/
	bool has_recently_exited(int64_t tid, int64_t ptid, uint64_t ts) const;

	// Returns true if the table is actually scanned
	// NOTE: this is implemented in sinsp.cpp so we can inline it from there
	inline bool remove_inactive_threads();
	void fix_sockets_coming_from_proc(bool resolve_hostname_and_port);

	// Shares content-identical fd entries between the tables built by the
	// initial /proc scan (fork-inherited fds appear once per process there);
	// copy-on-write covers any later divergence. Only meaningful right after
	// the initial scan.
	void deduplicate_fd_tables();

	void reset_child_dependencies();
	/* A full `/proc` scan starts: no thread is scanned yet. */
	void begin_full_proc_scan() { m_scanned_tids.clear(); }
	/* The full scan reported the thread `tid`, whether its entry is replaced or kept. */
	void on_thread_scanned(int64_t tid) { m_scanned_tids.insert(tid); }
	/* A refresh found that the known thread `known` started or stopped sharing the files of its
	 * process. It keeps its entry and takes the empty fd table of `scanned`, its new scan. */
	void rescan_files_sharing(sinsp_threadinfo& known, const sinsp_threadinfo& scanned);
	void create_thread_dependencies_after_proc_scan();
	/*!
	  \brief Look up a thread given its tid and return its information,
	   and optionally go dig into proc if the thread is not in the thread table.

	  \param tid the ID of the thread. In case of multi-thread processes,
	   this corresponds to the PID.

	  \return the \ref sinsp_threadinfo object containing full thread information
	   and state.

	  \note if you are interested in a process' information, just give this
	  function with the PID of the process.

	  @throws a sinsp_exception containing the error string is thrown in case
	   of failure.
	*/
	const threadinfo_map_t::ptr_t& get_thread(int64_t tid,
	                                          bool lookup_only = true,
	                                          bool main_thread = false);

	//
	// Note: lookup_only should be used when the query for the thread is made
	//       not as a consequence of an event for that thread arriving, but
	//       just for lookup reason. In that case, m_lastaccess_ts is not updated
	//       and m_last_tinfo is not set.
	//
	const threadinfo_map_t::ptr_t& find_thread(int64_t tid, bool lookup_only);

	/*!
	  \brief Get the parent of this thread. If the parent is dead, follow it to its reaper.

	  \return Pointer to the threadinfo, or NULL if it does not exist
	*/
	sinsp_threadinfo* get_parent_thread(const sinsp_threadinfo& tinfo);

	/*!
	  \brief Link the process of this thread past its dead parents. Also link it to a parent
	  known only by its tid, if the table has that parent now. Clone and execve call this,
	  because they write the process anyway.
	*/
	void update_parent_link(sinsp_threadinfo& tinfo);

	/*!
	  \brief Get the process that launched this thread's process (its parent) or any of its
	  ancestors.

	  \param thread_manager
	  \param n when 1 it will look for the parent process, when 2 the grandparent and so forth.

	  \return Pointer to the threadinfo or NULL if it doesn't exist
	*/
	sinsp_threadinfo* get_ancestor_process(sinsp_threadinfo& tinfo, uint32_t n = 1);
	//
	// Walk up the parent process hierarchy, calling the provided
	// function for each node. If the function returns false, the
	// traversal stops.
	//
	typedef std::function<bool(sinsp_threadinfo*)> visitor_func_t;
	void traverse_parent_state(sinsp_threadinfo& tinfo, visitor_func_t& visitor);

	sinsp_threadinfo* get_oldest_matching_ancestor(
	        sinsp_threadinfo* tinfo,
	        const std::function<int64_t(sinsp_threadinfo*)>& get_thread_id,
	        bool is_virtual_id = false);

	std::string get_ancestor_field_as_string(
	        sinsp_threadinfo* tinfo,
	        const std::function<int64_t(sinsp_threadinfo*)>& get_thread_id,
	        const std::function<std::string(sinsp_threadinfo*)>& get_field_str,
	        bool is_virtual_id = false);

	void dump_threads_to_file(scap_dumper_t* dumper);

	uint32_t get_thread_count() { return (uint32_t)m_threadtable.size(); }

	threadinfo_map_t* get_threads() { return &m_threadtable; }

	std::set<uint16_t> m_server_ports;

	void set_max_thread_table_size(uint32_t value);

	int32_t get_m_n_proc_lookups() const { return m_n_proc_lookups; }
	int32_t get_m_n_main_thread_lookups() const { return m_n_main_thread_lookups; }
	uint64_t get_m_n_proc_lookups_duration_ns() const { return m_n_proc_lookups_duration_ns; }
	void reset_thread_counters() {
		m_n_proc_lookups = 0;
		m_n_main_thread_lookups = 0;
		m_n_proc_lookups_duration_ns = 0;
	}

	void set_m_max_n_proc_lookups(int32_t val) { m_max_n_proc_lookups = val; }
	void set_m_max_n_proc_socket_lookups(int32_t val) { m_max_n_proc_socket_lookups = val; }
	/*!
	 * \brief Set time period for resetting process lookup counters
	 *
	 * Controls how frequently process lookup counters are reset, allowing
	 * the system to perform up to max_n_proc_lookups within each period.
	 * This prevents excessive OS queries while ensuring processes are still
	 * discovered over time.
	 *
	 * \param val Duration in milliseconds between counter resets (0 to disable)
	 *
	 * \see set_m_max_n_proc_lookups
	 */
	void set_proc_lookup_period_ms(uint64_t val) { m_proc_lookup_period = val * 1000000LL; }

	// ---- libsinsp::state::table implementation ----

	size_t entries_count() const override { return m_threadtable.size(); }

	void clear_entries() override { m_threadtable.clear(); }

	std::unique_ptr<libsinsp::state::table_entry> new_entry() const override;

	bool foreach_entry(std::function<bool(libsinsp::state::table_entry& e)> pred) override {
		return m_threadtable.loop([&pred](sinsp_threadinfo& e) { return pred(e); });
	}

	std::shared_ptr<libsinsp::state::table_entry> get_entry(const int64_t& key) override {
		return find_thread(key, true);
	}

	std::shared_ptr<libsinsp::state::table_entry> add_entry(
	        const int64_t& key,
	        std::unique_ptr<libsinsp::state::table_entry> entry) override {
		if(!entry) {
			throw sinsp_exception("null entry added to thread table");
		}
		auto tinfo = dynamic_cast<sinsp_threadinfo*>(entry.get());
		if(!tinfo) {
			throw sinsp_exception("unknown entry type added to thread table");
		}
		entry.release();
		tinfo->m_tid = key;
		return add_thread(std::unique_ptr<sinsp_threadinfo>(tinfo), true);
	}

	bool erase_entry(const int64_t& key) override {
		// todo(jasondellaluce): should we trigger the whole removal logic,
		// or should we just erase the table entry?
		// todo(jasondellaluce): should we make m_tid_to_remove a list, in case
		// we have more than one thread removed in a given event loop iteration?
		if(m_threadtable.get(key)) {
			this->remove_thread(key);
			return true;
		}
		return false;
	}

	inline sinsp_table<std::string>* get_table(std::string table) {
		if(m_foreign_tables.count(table) > 0) {
			return &m_foreign_tables.at(table);
		}
		return nullptr;
	}

	const std::shared_ptr<thread_group_info>& get_thread_group_info(const int64_t pid) const {
		if(const auto tgroup = m_thread_groups.find(pid); tgroup != m_thread_groups.end()) {
			return tgroup->second;
		}
		return m_nullptr_tginfo_ret;
	}

	void set_thread_group_info(const int64_t pid,
	                           const std::shared_ptr<thread_group_info>& tginfo) {
		// It should be impossible to have a pid conflict. Right now we manage it by replacing the
		// old entry with the new one.
		if(const auto [it, inserted] = m_thread_groups.emplace(pid, tginfo); !inserted) {
			it->second = tginfo;
		}
	}

	void create_thread_dependencies(const std::shared_ptr<sinsp_threadinfo>& tinfo);

	void thread_to_scap(sinsp_threadinfo& tinfo, scap_threadinfo* sctinfo);

	void maybe_log_max_lookup(int64_t tid, bool scan_sockets, uint64_t period);

	inline uint64_t get_last_flush_time_ns() const { return m_last_flush_time_ns; }

	inline void set_last_flush_time_ns(uint64_t v) { m_last_flush_time_ns = v; }

	inline uint32_t get_max_thread_table_size() const { return m_max_thread_table_size; }

	/*!
	  \brief Account the file descriptor for the provided thread.

	  \param tinfo The thread the provided fd must be accounted to.
	  \param fdinfo The file descriptor the provided thread must be accounted for.
	  \param resolve_hostname_and_port A flag indicating if, in case of socket file descriptors, the
	    hostname and port must be resolved.

	  \return the \ref sinsp_fdinfo object containing full file descriptor information.

	  \note tinfo must be a reference to a thread that is already present in the thread table.
	*/
	sinsp_fdinfo* add_thread_fd_from_scap(sinsp_threadinfo& tinfo,
	                                      const scap_fdinfo& fdinfo,
	                                      bool resolve_hostname_and_port);

private:
	/* Make the group of `last_thread` a tombstone, linked to its reaper if sinsp finds one. */
	void bury_thread_group(sinsp_threadinfo& last_thread);

	/* If the parent of the process of this thread is dead, link the process to the parent that a
	 * reader gets.
	 */
	void link_past_dead_parents(sinsp_threadinfo& tinfo);

	/* Link the new group of `tinfo` to the parent named by `ptid`, and publish it. */
	void link_and_publish_group(const std::shared_ptr<sinsp_threadinfo>& tinfo,
	                            const std::shared_ptr<thread_group_info>& tginfo,
	                            int64_t ptid);

	/* Give a thread that joined its group the fd table that it shares with the group, if any. */
	void share_fd_table_of_group(sinsp_threadinfo& tinfo);
	/* Whether the thread `tid` is in the thread table, alive, and holds `table`. */
	bool is_live_holder_of(int64_t tid, const sinsp_fdtable& table);
	/* Move the mount lookup of the table of `leaving` to another thread that holds the table. */
	void move_fd_table_lookup_off(sinsp_threadinfo& leaving);

	/* Link a group to `parent`. If the link is refused, leave the group unlinked, with `ptid`. */
	void relink_group(thread_group_info& tginfo,
	                  const std::shared_ptr<sinsp_threadinfo>& parent,
	                  int64_t ptid);

	/* A second, shorter clock, firing only while drops accumulate. */
	uint64_t m_purge_last_emerg_ns = 0;
	uint64_t m_purge_last_drops = 0;

	/* The counter reports the kernel's present while the consumer replays the
	 * past, so a trigger schedules a burst of scans, not one. */
	uint32_t m_purge_emerg_remaining = 0;

	/* A separate flag: the mark advances only on a scan, so 0 is legitimate. */
	bool m_purge_have_drop_sample = false;

	inline void clear_thread_pointers(sinsp_threadinfo& threadinfo);
	void free_dump_fdinfos(std::vector<scap_fdinfo*>* fdinfos_to_free);
	// Reports the fds of the table of `tinfo` to the observer as erased, when
	// the last thread that holds the table leaves. The table is not modified.
	void notify_process_fds_erased(sinsp_threadinfo& tinfo) const;
	// Whether another thread of the group, in the thread table, holds the fd
	// table of `tinfo`.
	bool fd_table_held_by_another_thread(const sinsp_threadinfo& tinfo);
	// Reports each distinct fd table of a group that dies with `last_thread`.
	void notify_group_fds_erased(sinsp_threadinfo& last_thread);

	// The following fields are externally provided and access to them is expected to be read-only.
	const sinsp_threadinfo_factory& m_threadinfo_factory;
	sinsp_observer* const& m_observer;
	const timestamper& m_timestamper;
	const int64_t& m_sinsp_pid;
	const uint64_t& m_threads_purging_scan_time_ns;
	const uint64_t& m_thread_timeout_ns;

	// The following fields are externally provided and expected to be populated/updated by the
	// thread manager.
	std::shared_ptr<sinsp_stats_v2> m_sinsp_stats_v2;
	scap_platform* const& m_scap_platform;
	scap_t* const& m_scap_handle;
	const std::shared_ptr<libsinsp::state::dynamic_field_infos> m_fdtable_dyn_fields;

	/* the key is the pid of the group, and the value is a shared pointer to the thread_group_info
	 */
	std::unordered_map<int64_t, std::shared_ptr<thread_group_info>> m_thread_groups;
	threadinfo_map_t m_threadtable;
	int64_t m_last_tid;
	std::shared_ptr<sinsp_threadinfo> m_last_tinfo;
	// The tids that the full scan in progress reported
	std::unordered_set<int64_t> m_scanned_tids;
	// While the groups join after a full refresh: the entries that the scan did not find again
	const std::unordered_set<const sinsp_threadinfo*>* m_stale_threads = nullptr;
	uint64_t m_last_flush_time_ns;
	// Increased legacy default of 131072 in January 2024 to prevent
	// possible drops due to full threadtable on more modern servers
	const uint32_t m_thread_table_default_size = 262144;
	uint32_t m_max_thread_table_size;
	int32_t m_n_proc_lookups = 0;
	uint64_t m_n_proc_lookups_duration_ns = 0;
	int32_t m_n_main_thread_lookups = 0;
	int32_t m_max_n_proc_lookups = -1;
	int32_t m_max_n_proc_socket_lookups = -1;
	uint64_t m_proc_lookup_period = 0;
	uint64_t m_last_proc_lookup_period_start = 0;

	const std::shared_ptr<sinsp_threadinfo>
	        m_nullptr_tinfo_ret;  // needed for returning a reference
	const std::shared_ptr<thread_group_info>
	        m_nullptr_tginfo_ret;  // needed for returning a reference

	// State table API field accessors to foreign keys written by plugins.
	std::map<std::string, libsinsp::state::accessor::typed_ptr<std::string>>
	        m_foreign_fields_accessors;
	// State tables exposed by plugins
	std::map<std::string, sinsp_table<std::string>> m_foreign_tables;

	// Ring buffer of recently-exited TIDs (from procexit events).
	// Used to prevent the caller's clone exit handler from re-adding
	// children that have already exited. Each entry stores a composite
	// key of (ptid, tid) packed into a uint64_t (upper 32 bits = ptid,
	// lower 32 bits = tid) alongside a timestamp for stale-entry
	// detection. The composite key avoids false positives from TID
	// recycling — both parent and child TIDs would need to be recycled
	// simultaneously for a collision to occur.
	struct recently_exited_entry {
		uint64_t key = 0;  // ((uint32_t)ptid << 32) | (uint32_t)tid
		uint64_t ts = 0;
	};
	static constexpr size_t RECENTLY_EXITED_RING_SIZE = 8192;
	std::array<recently_exited_entry, RECENTLY_EXITED_RING_SIZE> m_recently_exited_tids{};
	size_t m_recently_exited_write_idx = 0;

	// Tables and fields names.
	constexpr static auto s_thread_table_name = "threads";
};
