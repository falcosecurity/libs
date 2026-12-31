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

#include <helpers/threads_helpers.h>
#include <libsinsp/sinsp_observer.h>

/* The debug log lines about parent links, from the last capture_parent_link_logs() on. The
 * fixture resets the logger at the end of each test.
 */
static std::vector<std::string> s_parent_link_logs;

static void capture_parent_link_logs() {
	s_parent_link_logs.clear();
	libsinsp_logger()->set_severity(sinsp_logger::SEV_DEBUG);
	libsinsp_logger()->add_callback_log([](std::string&& str, sinsp_logger::severity) {
		if(str.find("parent link") != std::string::npos) {
			s_parent_link_logs.push_back(std::move(str));
		}
	});
}

static size_t count_parent_link_logs(const char* kind) {
	return std::count_if(
	        s_parent_link_logs.begin(),
	        s_parent_link_logs.end(),
	        [kind](const std::string& line) { return line.find(kind) != std::string::npos; });
}

/* These are a sort of e2e for the sinsp state, they assert some flows in sinsp */

TEST_F(sinsp_with_test_input, THRD_TABLE_check_default_tree) {
	/* This test allow us to trust the DEFAULT TREE in other tests */

	/* Instantiate the default tree */
	DEFAULT_TREE

	/* Check Thread info */
	ASSERT_THREAD_INFO_PIDS(INIT_TID, INIT_PID, INIT_PTID);
	ASSERT_THREAD_INFO_PIDS(p1_t1_tid, p1_t1_pid, p1_t1_ptid);
	ASSERT_THREAD_INFO_PIDS(p1_t2_tid, p1_t2_pid, p1_t2_ptid);
	ASSERT_THREAD_INFO_PIDS(p2_t1_tid, p2_t1_pid, p2_t1_ptid);
	ASSERT_THREAD_INFO_PIDS(p2_t2_tid, p2_t2_pid, p2_t2_ptid);
	ASSERT_THREAD_INFO_PIDS(p2_t3_tid, p2_t3_pid, p2_t3_ptid);
	ASSERT_THREAD_INFO_PIDS(p3_t1_tid, p3_t1_pid, p3_t1_ptid);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, p4_t1_ptid, p4_t1_vtid, p4_t1_vpid);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t2_tid, p4_t2_pid, p4_t2_ptid, p4_t2_vtid, p4_t2_vpid);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p5_t1_tid, p5_t1_pid, p5_t1_ptid, p5_t1_vtid, p5_t1_vpid);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p5_t2_tid, p5_t2_pid, p5_t2_ptid, p5_t2_vtid, p5_t2_vpid);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p6_t1_tid, p6_t1_pid, p6_t1_ptid, p6_t1_vtid, p6_t1_vpid);

	/* Check Thread group info */
	ASSERT_THREAD_GROUP_INFO(INIT_PID, 1, true, 1, 1, INIT_TID);
	ASSERT_THREAD_GROUP_INFO(p1_t1_pid, 2, false, 2, 2, p1_t1_tid, p1_t2_tid);
	ASSERT_THREAD_GROUP_INFO(p2_t1_pid, 3, false, 3, 3, p2_t1_tid, p2_t2_tid, p2_t3_tid);
	ASSERT_THREAD_GROUP_INFO(p3_t1_pid, 1, false, 1, 1, p3_t1_tid);
	ASSERT_THREAD_GROUP_INFO(p4_t2_pid, 2, true, 2, 2, p4_t1_tid, p4_t2_tid);
	ASSERT_THREAD_GROUP_INFO(p5_t1_pid, 2, false, 2, 2, p5_t1_tid, p5_t2_tid);
	ASSERT_THREAD_GROUP_INFO(p6_t1_pid, 1, false, 1, 1, p6_t1_tid);

	/* Check children */
	ASSERT_THREAD_CHILDREN(INIT_TID, 5, 5, p1_t1_tid, p1_t2_tid, p2_t1_tid, p2_t2_tid, p2_t3_tid);
	ASSERT_THREAD_CHILDREN(p2_t1_tid, 1, 1, p3_t1_tid);
	ASSERT_THREAD_CHILDREN(p3_t1_tid, 2, 2, p4_t1_tid, p4_t2_tid);
	ASSERT_THREAD_CHILDREN(p4_t2_tid, 2, 2, p5_t1_tid, p5_t2_tid);
	ASSERT_THREAD_CHILDREN(p5_t2_tid, 1, 1, p6_t1_tid);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_missing_init_in_proc) {
	int64_t p1_t1_tid = 2;
	int64_t p1_t1_pid = 2;
	int64_t p1_t1_ptid = INIT_TID;
	add_simple_thread(p1_t1_tid, p1_t1_pid, p1_t1_ptid);

	/* we will call `create_thread_dependencies` but `p1_t1_ptid` does not exist, so
	 * the thread has no parent link and keeps the ptid.
	 */
	open_inspector();

	/* Check the fake init thread info just created */
	auto p1_t1_tinfo = m_inspector.m_thread_manager->find_thread(p1_t1_tid, true).get();
	ASSERT_TRUE(p1_t1_tinfo);
	ASSERT_EQ(p1_t1_tinfo->m_tginfo->get_parent(), nullptr);
	ASSERT_EQ(p1_t1_tinfo->get_ptid(), p1_t1_ptid);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_check_init_process_creation) {
	/* Right now we have only the init process here */
	add_default_init_thread();
	open_inspector();
	sinsp_threadinfo* tinfo = m_inspector.m_thread_manager->find_thread(INIT_TID, true).get();
	ASSERT_TRUE(tinfo);
	ASSERT_TRUE(tinfo->is_main_thread());
	ASSERT_EQ(tinfo->get_main_thread(), tinfo);
	ASSERT_EQ(m_inspector.m_thread_manager->find_thread(tinfo->get_ptid(), true), nullptr);
	ASSERT_EQ(tinfo->m_tid, INIT_TID);
	ASSERT_EQ(tinfo->m_pid, INIT_PID);
	ASSERT_EQ(tinfo->get_ptid(), INIT_PTID);

	/* assert thread group info */
	ASSERT_TRUE(tinfo->m_tginfo);
	ASSERT_EQ(tinfo->m_tginfo->get_thread_count(), 1);
	ASSERT_EQ(tinfo->m_tginfo->is_reaper(), true);
	ASSERT_EQ(tinfo->m_tginfo->get_thread_list().front().lock().get(), tinfo);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_create_thread_dependencies_after_proc_scan) {
	/* - init
	 *  - p1_t1
	 *   - p2_t1
	 *  - p1_t2
	 *  - p1_t3 (invalid)
	 *   - p3_t1
	 * - init_t2
	 * - init_t3
	 */

	add_default_init_thread();

	/* p1_t1 */
	int64_t p1_t1_tid = 24;
	int64_t p1_t1_pid = 24;
	int64_t p1_t1_ptid = INIT_PID;

	/* p2_t1 */
	int64_t p2_t1_tid = 30;
	int64_t p2_t1_pid = 30;
	int64_t p2_t1_ptid = 24;

	/* p1_t2 */
	int64_t p1_t2_tid = 25;
	int64_t p1_t2_pid = 24;
	int64_t p1_t2_ptid = INIT_PID;

	/* p1_t3, this is invalid */
	int64_t p1_t3_tid = 26;
	int64_t p1_t3_pid = -1;
	int64_t p1_t3_ptid = -1;

	/* p3_t1, this is a child of the invalid one */
	int64_t p3_t1_tid = 40;
	int64_t p3_t1_pid = 40;
	int64_t p3_t1_ptid = 26; /* this parent doesn't exist we will reparent it to init */

	/* init_t2, this is a thread of init */
	int64_t init_t2_tid = 2;
	int64_t init_t2_pid = INIT_PID;
	int64_t init_t2_ptid = INIT_PTID;

	/* init_t3, this is a thread of init */
	int64_t init_t3_tid = 3;
	int64_t init_t3_pid = INIT_PID;
	int64_t init_t3_ptid = INIT_PTID;

	/* Populate thread table */
	add_simple_thread(p2_t1_tid, p2_t1_pid, p2_t1_ptid);
	add_simple_thread(p3_t1_tid, p3_t1_pid, p3_t1_ptid);
	add_simple_thread(p1_t1_tid, p1_t1_pid, p1_t1_ptid);
	add_simple_thread(p1_t2_tid, p1_t2_pid, p1_t2_ptid);
	add_simple_thread(p1_t3_tid, p1_t3_pid, p1_t3_ptid);
	add_simple_thread(init_t2_tid, init_t2_pid, init_t2_ptid);
	add_simple_thread(init_t3_tid, init_t3_pid, init_t3_ptid);

	/* Here we fill the thread table */
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;

	ASSERT_EQ(8, thread_manager->get_thread_count());

	/* Children */
	ASSERT_THREAD_CHILDREN(INIT_TID, 2, 2, p1_t1_tid, p1_t2_tid);
	ASSERT_THREAD_CHILDREN(p1_t1_tid, 1, 1, p2_t1_tid);
	ASSERT_THREAD_CHILDREN(p1_t3_tid, 0, 0);

	/* Thread group */
	ASSERT_THREAD_GROUP_INFO(INIT_PID, 3, true, 3, 3, INIT_TID, init_t2_tid, init_t3_tid);
	ASSERT_THREAD_GROUP_INFO(p1_t1_pid, 2, false, 2, 2, p1_t1_tid, p1_t2_tid);
	ASSERT_THREAD_GROUP_INFO(p2_t1_pid, 1, false, 1, 1, p2_t1_tid)
	ASSERT_THREAD_GROUP_INFO(p3_t1_pid, 1, false, 1, 1, p3_t1_tid)

	auto p1_t3_tinfo = thread_manager->find_thread(p1_t3_tid, true).get();
	ASSERT_TRUE(p1_t3_tinfo);
	ASSERT_FALSE(p1_t3_tinfo->m_tginfo);
	ASSERT_EQ(p1_t3_tinfo->get_ptid(), -1);

	/* These shouldn't be init children their parent should be `0` */
	ASSERT_THREAD_INFO_PIDS(init_t2_tid, init_t2_pid, init_t2_ptid);
	ASSERT_THREAD_INFO_PIDS(init_t3_tid, init_t3_pid, init_t3_ptid);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_purge_on_proc_exit_drops) {
	DEFAULT_TREE

	auto& thread_manager = m_inspector.m_thread_manager;
	const uint64_t now = 1000 * ONE_SECOND_IN_NS;

	/* p6 is the dropped exit; the rest are live. */
	const std::vector<int64_t> live =
	        {INIT_TID, p1_t1_pid, p2_t1_pid, p3_t1_pid, p4_t1_pid, p5_t1_pid};

	purge_on_drops(now, 0, live);
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS, thread_manager->get_thread_count());

	purge_on_drops(now + 60 * ONE_SECOND_IN_NS, PURGE_DROP_THRESHOLD_TOTAL / 2, live);
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS, thread_manager->get_thread_count());

	purge_on_drops(now + 120 * ONE_SECOND_IN_NS, PURGE_DROP_THRESHOLD_TOTAL * 2, live);
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS - 1, thread_manager->get_thread_count());
	ASSERT_FALSE(thread_manager->find_thread(p6_t1_tid, true).get());
}

TEST_F(sinsp_with_test_input, THRD_TABLE_purge_drop_mark_accumulates) {
	DEFAULT_TREE

	auto& thread_manager = m_inspector.m_thread_manager;
	uint64_t t = 1000 * ONE_SECOND_IN_NS;

	const std::vector<int64_t> live =
	        {INIT_TID, p1_t1_pid, p2_t1_pid, p3_t1_pid, p4_t1_pid, p5_t1_pid};

	purge_on_drops(t, 0, live); /* seed */
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS, thread_manager->get_thread_count());

	/* Each step is under the threshold; only the sum crosses it. */
	const uint64_t step = PURGE_DROP_THRESHOLD_TOTAL / 3;
	uint64_t total = 0;
	for(int i = 0; i < 3; i++) {
		total += step;
		t += 60 * ONE_SECOND_IN_NS;
		purge_on_drops(t, total, live);
		ASSERT_EQ(DEFAULT_TREE_NUM_PROCS, thread_manager->get_thread_count())
		        << "fired early at drops=" << total;
	}

	total += step;
	t += 60 * ONE_SECOND_IN_NS;
	purge_on_drops(t, total, live);
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS - 1, thread_manager->get_thread_count());
}

TEST_F(sinsp_with_test_input, THRD_TABLE_purge_without_live_pids_keeps_the_table) {
	DEFAULT_TREE

	auto& thread_manager = m_inspector.m_thread_manager;
	uint64_t t = 1000 * ONE_SECOND_IN_NS;

	/* No pid list: the platform declines, as one without a procfs does. */
	purge_on_drops(t, 0, {});
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS, thread_manager->get_thread_count());

	t += 60 * ONE_SECOND_IN_NS;
	purge_on_drops(t, PURGE_DROP_THRESHOLD_TOTAL * 2, {});
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS, thread_manager->get_thread_count());
}

TEST_F(sinsp_with_test_input, THRD_TABLE_remove_inactive_threads) {
	DEFAULT_TREE

	set_threadinfo_last_access_time(INIT_TID, 70);
	set_threadinfo_last_access_time(p1_t1_tid, 70);
	set_threadinfo_last_access_time(p1_t2_tid, 70);
	set_threadinfo_last_access_time(p2_t1_tid, 70);
	set_threadinfo_last_access_time(p3_t1_tid, 70);
	set_threadinfo_last_access_time(p4_t1_tid, 70);
	set_threadinfo_last_access_time(p4_t2_tid, 70);
	set_threadinfo_last_access_time(p5_t1_tid, 70);
	set_threadinfo_last_access_time(p5_t2_tid, 70);
	set_threadinfo_last_access_time(p6_t1_tid, 70);
	set_threadinfo_last_access_time(p2_t2_tid, 70);
	set_threadinfo_last_access_time(p2_t3_tid, 70);

	auto& thread_manager = m_inspector.m_thread_manager;

	/* This should remove no one */
	remove_inactive_threads(80, 20);
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS, thread_manager->get_thread_count());

	/* mark p2_t1 and p2_t3 to remove */
	set_threadinfo_last_access_time(p2_t1_tid, 20);
	set_threadinfo_last_access_time(p2_t3_tid, 20);

	/* p2_t1 shouldn't be removed from the table since it is a leader thread and we still have some
	 * threads in that group while p2_t3 should be removed.
	 */
	remove_inactive_threads(80, 20);
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS - 1, thread_manager->get_thread_count());
	ASSERT_THREAD_GROUP_INFO(p2_t1_pid, 1, false, 2, 2, p2_t1_tid, p2_t2_tid);

	/* Calling PRCTL on an unknown thread should generate an invalid thread */
	int64_t unknown_tid = 61103;
	add_event_advance_ts(increasing_ts(),
	                     unknown_tid,
	                     PPME_SYSCALL_PRCTL_X,
	                     4,
	                     (int64_t)0,
	                     PPM_PR_GET_CHILD_SUBREAPER,
	                     "<NA>",
	                     (int64_t)0);

	auto unknown_tinfo = thread_manager->find_thread(unknown_tid, true).get();
	ASSERT_TRUE(unknown_tinfo);
	ASSERT_FALSE(unknown_tinfo->m_tginfo);
	ASSERT_EQ(unknown_tinfo->get_ptid(), -1);

	/* This call should remove only invalid threads */
	remove_inactive_threads(80, 20);
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS - 1, thread_manager->get_thread_count());

	/* successive remove call on `p2_t1` do nothing since it is a main thread */
	thread_manager->remove_thread(p2_t1_tid);
	thread_manager->remove_thread(p2_t1_tid);
	ASSERT_EQ(DEFAULT_TREE_NUM_PROCS - 1, thread_manager->get_thread_count());
}

TEST_F(sinsp_with_test_input, THRD_TABLE_traverse_default_tree) {
	/* Instantiate the default tree */
	DEFAULT_TREE

	std::vector<int64_t> traverse_parents;
	sinsp_thread_manager::visitor_func_t visitor = [&traverse_parents](sinsp_threadinfo* pt) {
		/* we stop when we reach the init parent */
		traverse_parents.push_back(pt->m_tid);
		if(pt->m_tid == INIT_TID) {
			return false;
		}
		return true;
	};

	const auto& thread_manager = m_inspector.m_thread_manager;

	/*=============================== p4_t1 traverse ===========================*/

	sinsp_threadinfo* tinfo = thread_manager->find_thread(p4_t1_tid, true).get();
	ASSERT_TRUE(tinfo);

	std::vector<int64_t> expected_p4_traverse_parents = {p4_t1_ptid, p3_t1_ptid, p2_t1_ptid};

	traverse_parents.clear();
	m_inspector.m_thread_manager->traverse_parent_state(*tinfo, visitor);
	ASSERT_EQ(traverse_parents, expected_p4_traverse_parents);

	/*=============================== p4_t1 traverse ===========================*/

	/*=============================== p5_t2 traverse ===========================*/

	tinfo = thread_manager->find_thread(p5_t2_tid, true).get();
	ASSERT_TRUE(tinfo);

	std::vector<int64_t> expected_p5_traverse_parents = {p5_t2_ptid,
	                                                     p4_t2_ptid,
	                                                     p3_t1_ptid,
	                                                     p2_t1_ptid};

	traverse_parents.clear();
	m_inspector.m_thread_manager->traverse_parent_state(*tinfo, visitor);
	ASSERT_EQ(traverse_parents, expected_p5_traverse_parents);

	/*=============================== p5_t2 traverse ===========================*/

	/*=============================== remove threads ===========================*/

	/* Remove p4_t2 */
	ASSERT_THREAD_CHILDREN(p4_t1_tid, 0, 0)
	/* the reaper is the other thread in the group */
	remove_thread(p4_t2_tid, p4_t1_tid);
	ASSERT_THREAD_GROUP_INFO(p4_t1_pid, 1, true, 2, 1, p4_t1_tid)
	ASSERT_THREAD_CHILDREN(p4_t1_tid, 2, 2, p5_t1_tid, p5_t2_tid)

	/* Remove p5_t2 */
	ASSERT_THREAD_CHILDREN(p5_t1_tid, 0, 0)
	remove_thread(p5_t2_tid, p5_t1_tid);
	ASSERT_THREAD_CHILDREN(p5_t1_tid, 1, 1, p6_t1_tid)

	/* Remove p5_t1 */
	remove_thread(p5_t1_tid, p4_t1_tid);

	/* Now p6_t1 should be assigned to p4_t1 since it is the reaper */
	ASSERT_THREAD_CHILDREN(p4_t1_tid, 3, 1, p6_t1_tid)

	/* Set p2_t1 group as reaper, emulate prctl */
	auto tginfo = thread_manager->get_thread_group_info(p2_t1_pid).get();
	tginfo->set_reaper(true);

	ASSERT_THREAD_GROUP_INFO(p2_t1_pid, 3, true, 3, 3, p2_t1_tid, p2_t2_tid, p2_t3_tid)

	/* Remove p2_t1 */
	ASSERT_THREAD_CHILDREN(p2_t2_tid, 0, 0)
	remove_thread(p2_t1_tid, p2_t2_tid);
	ASSERT_THREAD_CHILDREN(p2_t2_tid, 1, 1, p3_t1_tid)

	/* Remove p2_t2 */
	ASSERT_THREAD_CHILDREN(p2_t3_tid, 0, 0)
	remove_thread(p2_t2_tid, p2_t3_tid);
	/* Please note that the parent of `p2_t2` is `init` since it was created with
	 * CLONE_PARENT flag.
	 */
	ASSERT_THREAD_CHILDREN(p2_t3_tid, 1, 1, p3_t1_tid)

	/* Remove p3_t1 */
	remove_thread(p3_t1_tid, p2_t3_tid);
	ASSERT_THREAD_CHILDREN(p2_t3_tid, 2, 1, p4_t1_tid)

	/*=============================== remove threads ===========================*/

	/*=============================== p6_t1 traverse ===========================*/

	tinfo = thread_manager->find_thread(p6_t1_tid, true).get();
	ASSERT_TRUE(tinfo);

	std::vector<int64_t> expected_p6_traverse_parents = {p4_t1_tid, p2_t3_tid, INIT_TID};

	traverse_parents.clear();
	m_inspector.m_thread_manager->traverse_parent_state(*tinfo, visitor);
	ASSERT_EQ(traverse_parents, expected_p6_traverse_parents);

	/*=============================== p6_t1 traverse ===========================*/
}

/* The ptid of a thread in a group is read-only, on the thread and through the thread table. */
TEST_F(sinsp_with_test_input, THRD_TABLE_ptid_is_read_only_in_the_process_tree) {
	DEFAULT_TREE

	const auto& thread_manager = m_inspector.m_thread_manager;
	auto p3 = thread_manager->find_thread(p3_t1_tid, true);
	ASSERT_THROW(p3->set_ptid(p4_t1_tid), sinsp_exception);
	ASSERT_EQ(p3->get_ptid(), p3_t1_ptid);

	libsinsp::state::sinsp_table_owner owner;
	const auto& field = thread_manager->get_field("ptid", SS_PLUGIN_ST_INT64);
	ss_plugin_state_data in{};
	in.s64 = p4_t1_tid;
	ASSERT_EQ(thread_manager->write_entry_field(&owner, p3.get(), &field, &in), SS_PLUGIN_FAILURE);
	ASSERT_EQ(p3->get_ptid(), p3_t1_ptid);

	/* A thread that is not in the table yet accepts the write */
	auto entry = thread_manager->new_entry();
	ASSERT_EQ(thread_manager->write_entry_field(&owner, entry.get(), &field, &in),
	          SS_PLUGIN_SUCCESS);
	ASSERT_EQ(static_cast<sinsp_threadinfo*>(entry.get())->get_ptid(), p4_t1_tid);
}

/* A thread without a group has no parent to follow. Two such threads that name each other as
 * parents cannot make a walk loop.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_walk_from_a_thread_out_of_the_tree_ends) {
	add_default_init_thread();
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	for(const auto& [tid, ptid] : {std::pair<int64_t, int64_t>{100, 101}, {101, 100}}) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = -1;
		thread->set_ptid(ptid);
		thread_manager->add_thread(std::move(thread), true);
	}

	auto tinfo = thread_manager->find_thread(100, true);
	ASSERT_EQ(tinfo->m_tginfo, nullptr);
	ASSERT_EQ(thread_manager->get_parent_thread(*tinfo), nullptr);
	uint32_t visited = 0;
	sinsp_thread_manager::visitor_func_t visitor = [&visited](sinsp_threadinfo*) {
		return ++visited < 1000;
	};
	thread_manager->traverse_parent_state(*tinfo, visitor);
	ASSERT_EQ(visited, 0);
}

/* relink() refuses a link that goes up in rank, also when the link closes no cycle. Here,
 * the test first moves a off the chain of c, and then puts a under c.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_relink_up_in_rank_is_refused) {
	add_default_init_thread();
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	const int64_t a = 10;
	const int64_t b = 11;
	const int64_t c = 12;
	generate_clone_x_event(0, a, a, INIT_TID);
	generate_clone_x_event(0, b, b, a);
	generate_clone_x_event(0, c, c, b);
	auto a_tinfo = thread_manager->find_thread(a, true);
	auto b_tinfo = thread_manager->find_thread(b, true);
	auto c_tinfo = thread_manager->find_thread(c, true);

	const auto& init_group = thread_manager->get_thread_group_info(INIT_PID);
	ASSERT_TRUE(b_tinfo->m_tginfo->relink(init_group, INIT_TID));
	ASSERT_FALSE(a_tinfo->m_tginfo->relink(c_tinfo->m_tginfo, c));
	ASSERT_EQ(a_tinfo->m_tginfo->get_parent(), init_group);
	ASSERT_TRUE(c_tinfo->m_tginfo->chain_ends());
}

/* The depth is more than any cap, because a process tree has no depth limit. */
static constexpr int64_t s_deep_tree = 300;

TEST_F(sinsp_with_test_input, THRD_TABLE_traverse_deep_chain) {
	add_default_init_thread();
	open_inspector();

	/* init <- 2 <- 3 <- ... <- s_deep_tree + 1 */
	for(int64_t tid = 2; tid <= s_deep_tree + 1; tid++) {
		generate_clone_x_event(0, tid, tid, tid - 1);
	}

	const auto& thread_manager = m_inspector.m_thread_manager;
	auto leaf = thread_manager->find_thread(s_deep_tree + 1, true).get();
	ASSERT_TRUE(leaf);

	int64_t visited = 0;
	int64_t last = -1;
	sinsp_thread_manager::visitor_func_t visitor = [&](sinsp_threadinfo* pt) {
		visited++;
		last = pt->m_tid;
		return true;
	};
	thread_manager->traverse_parent_state(*leaf, visitor);
	ASSERT_EQ(visited, s_deep_tree);
	ASSERT_EQ(last, INIT_TID);

	auto top = thread_manager->get_ancestor_process(*leaf, s_deep_tree);
	ASSERT_TRUE(top);
	ASSERT_EQ(top->m_tid, INIT_TID);
}

/* Every ancestor is a subreaper, and they die from the bottom up. The ancestor above reaps each
 * one. At the end, the leaf is under init.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_reparenting_through_a_deep_chain_of_reapers) {
	add_default_init_thread();
	open_inspector();
	for(int64_t tid = 2; tid <= s_deep_tree + 1; tid++) {
		generate_clone_x_event(0, tid, tid, tid - 1);
		m_inspector.m_thread_manager->get_thread_group_info(tid)->set_reaper(true);
	}

	for(int64_t tid = s_deep_tree; tid >= 2; tid--) {
		remove_thread(tid, tid - 1);
	}
	ASSERT_THREAD_INFO_PIDS(s_deep_tree + 1, s_deep_tree + 1, INIT_TID);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_reparenting_through_a_deep_chain_without_kernel_reaper) {
	add_default_init_thread();
	open_inspector();
	for(int64_t tid = 2; tid <= s_deep_tree + 1; tid++) {
		generate_clone_x_event(0, tid, tid, tid - 1);
		m_inspector.m_thread_manager->get_thread_group_info(tid)->set_reaper(true);
	}

	/* -1: the kernel did not give the reaper */
	for(int64_t tid = s_deep_tree; tid >= 2; tid--) {
		remove_thread(tid, -1);
	}
	ASSERT_THREAD_INFO_PIDS(s_deep_tree + 1, s_deep_tree + 1, INIT_TID);
}

/* A loop in the /proc ppids is longer than any cap. sinsp refuses the link that closes it. */
TEST_F(sinsp_with_test_input, THRD_TABLE_proc_scan_long_ppid_loop) {
	capture_parent_link_logs();
	add_default_init_thread();
	for(int64_t i = 0; i < s_deep_tree; i++) {
		add_simple_thread(1000 + i, 1000 + i, 1000 + (i + 1) % s_deep_tree);
	}
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	auto tinfo = thread_manager->find_thread(1000, true).get();
	ASSERT_TRUE(tinfo);
	uint64_t visited = 0;
	sinsp_thread_manager::visitor_func_t visitor = [&visited](sinsp_threadinfo*) {
		visited++;
		return true;
	};
	thread_manager->traverse_parent_state(*tinfo, visitor);
	ASSERT_LT(visited, s_deep_tree);

	/* sinsp refuses only the link that closes the loop, and keeps its tid */
	int64_t unlinked = 0;
	for(int64_t i = 0; i < s_deep_tree; i++) {
		auto thread = thread_manager->find_thread(1000 + i, true);
		ASSERT_TRUE(thread->m_tginfo->chain_ends());
		if(thread->m_tginfo->get_parent() == nullptr) {
			unlinked++;
			ASSERT_EQ(thread->get_ptid(), 1000 + (i + 1) % s_deep_tree);
		}
	}
	ASSERT_EQ(unlinked, 1);
	ASSERT_EQ(count_parent_link_logs("Refused"), 1);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_remove_thread_group_main_thread_first) {
	DEFAULT_TREE

	/* We remove the main thread, but it is only marked as dead */
	remove_thread(p5_t1_tid, 0);
	ASSERT_THREAD_GROUP_INFO(p5_t1_pid, 1, false, 2, 2, p5_t1_tid, p5_t2_tid)

	/* We remove the secondary thread, and we should remove the whole group */
	remove_thread(p5_t2_tid, 0);

	ASSERT_FALSE(m_inspector.m_thread_manager->get_thread_group_info(p5_t1_pid));
	ASSERT_MISSING_THREAD_INFO(p5_t1_tid, true)
	ASSERT_MISSING_THREAD_INFO(p5_t2_tid, true)
}

TEST_F(sinsp_with_test_input, THRD_TABLE_remove_thread_group_secondary_thread_first) {
	DEFAULT_TREE

	/* We remove the secondary thread */
	remove_thread(p5_t2_tid, 0);
	ASSERT_THREAD_GROUP_INFO(p5_t1_pid, 1, false, 2, 1, p5_t1_tid)

	remove_thread(p5_t1_tid, 0);

	ASSERT_FALSE(m_inspector.m_thread_manager->get_thread_group_info(p5_t1_pid));
	ASSERT_MISSING_THREAD_INFO(p5_t1_tid, true)
	ASSERT_MISSING_THREAD_INFO(p5_t2_tid, true)
}

TEST_F(sinsp_with_test_input, THRD_TABLE_thread_left_by_a_dead_group_has_no_main_thread) {
	DEFAULT_TREE
	m_inspector.set_auto_threads_purging(false);
	const auto& thread_manager = m_inspector.m_thread_manager;

	/* All the threads of p2 exit, but nothing removes them yet */
	generate_proc_exit_event(p2_t1_tid, INIT_TID);
	generate_proc_exit_event(p2_t2_tid, 0);
	generate_proc_exit_event(p2_t3_tid, 0);
	generate_random_event();
	ASSERT_THREAD_GROUP_INFO(p2_t1_pid, 0, false, 3, 3, p2_t1_tid, p2_t2_tid, p2_t3_tid);

	/* The removal of p2_t2 buries the group, with its main thread. p2_t3 stays in the table. */
	thread_manager->remove_thread(p2_t2_tid);
	ASSERT_FALSE(thread_manager->get_thread_group_info(p2_t1_pid));
	ASSERT_MISSING_THREAD_INFO(p2_t1_tid, true);
	ASSERT_MISSING_THREAD_INFO(p2_t2_tid, true);
	auto p2_t3 = thread_manager->find_thread(p2_t3_tid, true).get();
	ASSERT_TRUE(p2_t3);
	ASSERT_EQ(p2_t3->get_main_thread(), nullptr);

	thread_manager->remove_thread(p2_t3_tid);
	ASSERT_MISSING_THREAD_INFO(p2_t3_tid, true);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_thread_left_by_a_dead_group_leaves_a_new_process_alone) {
	DEFAULT_TREE
	m_inspector.set_auto_threads_purging(false);
	const auto& thread_manager = m_inspector.m_thread_manager;

	/* The kernel names a reaper only for the exit of p2_t3, so a second burial would link the
	 * tombstone to it.
	 */
	generate_proc_exit_event(p2_t1_tid, INIT_TID);
	generate_proc_exit_event(p2_t2_tid, 0);
	generate_proc_exit_event(p2_t3_tid, INIT_TID);
	generate_random_event();
	thread_manager->remove_thread(p2_t2_tid);

	/* A new process takes the pid of p2 while p2_t3 is still in the table */
	auto old_group = thread_manager->find_thread(p2_t3_tid, true)->m_tginfo;
	auto new_main = m_inspector.get_threadinfo_factory().create();
	new_main->m_tid = p2_t1_tid;
	new_main->m_pid = p2_t1_pid;
	new_main->set_ptid(INIT_TID);
	new_main->m_comm = "new";
	thread_manager->add_thread(std::move(new_main), true);
	auto new_group = thread_manager->get_thread_group_info(p2_t1_pid);
	ASSERT_TRUE(new_group);
	ASSERT_NE(new_group, old_group);
	auto old_parent = old_group->get_parent();

	/* The removal of p2_t3 does not bury its group again, and leaves the new process alone */
	thread_manager->remove_thread(p2_t3_tid);
	ASSERT_MISSING_THREAD_INFO(p2_t3_tid, true);
	ASSERT_MISSING_THREAD_INFO(p2_t1_tid, false);
	ASSERT_EQ(thread_manager->find_thread(p2_t1_tid, true)->m_comm, "new");
	ASSERT_EQ(thread_manager->get_thread_group_info(p2_t1_pid), new_group);
	ASSERT_EQ(old_group->get_parent(), old_parent);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_manage_proc_exit_event_lost) {
	DEFAULT_TREE

	/* Let's imagine we miss the exit event on p5_t2. At a certain point
	 * we will try to remove it.
	 */
	m_inspector.m_thread_manager->remove_thread(p5_t2_tid);

	/* Thanks to userspace logic p5_t1 should be the new reaper */
	ASSERT_THREAD_GROUP_INFO(p5_t1_tid, 1, false, 2, 1);
	ASSERT_THREAD_CHILDREN(p5_t1_tid, 1, 1, p6_t1_tid);
	ASSERT_MISSING_THREAD_INFO(p5_t2_tid, true);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_ignore_not_existent_reaper) {
	DEFAULT_TREE

	/* not existent reaper, our userspace logic should be able
	 * to assign the right reaper if it doesn't find the one suggested
	 * by the kernel.
	 */
	int64_t unknown_reaper_tid = 50000;
	remove_thread(p2_t1_tid, unknown_reaper_tid);

	const auto& thread_manager = m_inspector.m_thread_manager;

	/* p2_t1 is not expired since it is a main thread and the reaper flag should not be set */
	ASSERT_THREAD_GROUP_INFO(p2_t1_pid, 2, false, 3, 3);
	auto p2_t1_tinfo = thread_manager->find_thread(p2_t1_tid, true).get();
	ASSERT_TRUE(p2_t1_tinfo);

	/* While the group lives, its children go to its first live thread. The reaper from the kernel
	 * counts only after the process is gone.
	 */
	ASSERT_THREAD_INFO_PIDS(p3_t1_tid, p3_t1_pid, p2_t2_tid);
	ASSERT_THREAD_CHILDREN(p2_t2_tid, 1, 1, p3_t1_tid);
	ASSERT_FALSE(thread_manager->find_thread(unknown_reaper_tid, true));
}

TEST_F(sinsp_with_test_input, THRD_TABLE_reparenting_in_the_default_tree) {
	DEFAULT_TREE

	/* p5_t1 has no children, when p5_t2 dies p5_t1 receives p6_t1 as child */
	ASSERT_THREAD_CHILDREN(p5_t1_tid, 0, 0);
	ASSERT_THREAD_CHILDREN(p5_t2_tid, 1, 1, p6_t1_tid);
	remove_thread(p5_t2_tid, p5_t1_tid);
	ASSERT_THREAD_CHILDREN(p5_t1_tid, 1, 1, p6_t1_tid);
	ASSERT_MISSING_THREAD_INFO(p5_t2_tid, true);

	remove_thread(p4_t2_tid, p4_t1_tid);
	ASSERT_THREAD_CHILDREN(p4_t1_tid, 1, 1, p5_t1_tid);
	ASSERT_MISSING_THREAD_INFO(p4_t2_tid, true);

	ASSERT_THREAD_GROUP_INFO(p2_t1_pid, 3, false, 3, 3);
	/* The kernel says that p2_t1 is a new reaper */
	remove_thread(p4_t1_tid, p2_t1_tid);
	ASSERT_THREAD_CHILDREN(p2_t1_tid, 2, 2, p5_t1_tid);
	ASSERT_MISSING_THREAD_INFO(p4_t1_tid, true);

	/* the reaper flag should be set */
	ASSERT_THREAD_GROUP_INFO(p2_t1_pid, 3, true, 3, 3);
}

/* If the kernel does not give the reaper, the children of a dead process go to the nearest
 * subreaper above it.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_reparenting_to_subreaper_without_kernel_reaper) {
	DEFAULT_TREE

	m_inspector.m_thread_manager->get_thread_group_info(p2_t1_pid)->set_reaper(true);

	/* -1: the kernel did not give the reaper */
	remove_thread(p3_t1_tid, -1);
	ASSERT_MISSING_THREAD_INFO(p3_t1_tid, true);

	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, p2_t1_tid, p4_t1_vtid, p4_t1_vpid);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t2_tid, p4_t2_pid, p2_t1_tid, p4_t2_vtid, p4_t2_vpid);

	ASSERT_THREAD_CHILDREN(p2_t1_tid, 3, 2, p4_t1_tid, p4_t2_tid);
}

/* If no subreaper is between them, the children go to init. */
TEST_F(sinsp_with_test_input, THRD_TABLE_reparenting_to_init_without_kernel_reaper) {
	DEFAULT_TREE

	const auto& thread_manager = m_inspector.m_thread_manager;
	auto p3_group = thread_manager->get_thread_group_info(p3_t1_pid);
	remove_thread(p3_t1_tid, -1);
	ASSERT_EQ(p3_group->get_parent(), thread_manager->get_thread_group_info(INIT_PID));

	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, INIT_TID, p4_t1_vtid, p4_t1_vpid);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t2_tid, p4_t2_pid, INIT_TID, p4_t2_vtid, p4_t2_vpid);
}

/* The reaper is picked when the process dies, as the kernel does. A subreaper set after the
 * death does not take the children.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_reparenting_ignores_subreaper_set_after_death) {
	DEFAULT_TREE

	remove_thread(p3_t1_tid, -1);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, INIT_TID, p4_t1_vtid, p4_t1_vpid);

	m_inspector.m_thread_manager->get_thread_group_info(p2_t1_pid)->set_reaper(true);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, INIT_TID, p4_t1_vtid, p4_t1_vpid);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t2_tid, p4_t2_pid, INIT_TID, p4_t2_vtid, p4_t2_vpid);
}

/* 0 from the kernel: the process had no children, so the exit does not search for a reaper. A
 * child that sinsp has anyway gets no parent.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_no_reaper_search_when_the_kernel_saw_no_children) {
	DEFAULT_TREE

	const auto& thread_manager = m_inspector.m_thread_manager;
	thread_manager->get_thread_group_info(p2_t1_pid)->set_reaper(true);
	auto p3_group = thread_manager->get_thread_group_info(p3_t1_pid);
	remove_thread(p3_t1_tid, 0);
	ASSERT_EQ(p3_group->get_parent(), nullptr);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, 0, p4_t1_vtid, p4_t1_vpid);
}

/* A subreaper that took the children keeps them when it stops being a subreaper. */
TEST_F(sinsp_with_test_input, THRD_TABLE_reparenting_keeps_subreaper_cleared_after_death) {
	DEFAULT_TREE

	const auto& thread_manager = m_inspector.m_thread_manager;
	thread_manager->get_thread_group_info(p2_t1_pid)->set_reaper(true);
	remove_thread(p3_t1_tid, -1);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, p2_t1_tid, p4_t1_vtid, p4_t1_vpid);

	thread_manager->get_thread_group_info(p2_t1_pid)->set_reaper(false);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, p2_t1_tid, p4_t1_vtid, p4_t1_vpid);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t2_tid, p4_t2_pid, p2_t1_tid, p4_t2_vtid, p4_t2_vpid);
}

/* The search stays in the pid namespace of the dead process. p4 is in a container and its
 * parent p3 is not, so the children of p4 get no parent. A subreaper set later does not change
 * that.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_reparenting_stops_at_pid_namespace) {
	DEFAULT_TREE

	remove_thread(p5_t2_tid, -1);
	remove_thread(p5_t1_tid, -1);
	/* p4 is the init of the container (vpid 1), so it is a reaper. Its main thread takes p6. */
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p6_t1_tid, p6_t1_pid, p4_t1_tid, p6_t1_vtid, p6_t1_vpid);

	const auto& thread_manager = m_inspector.m_thread_manager;
	auto p4_group = thread_manager->get_thread_group_info(p4_t1_pid);
	remove_thread(p4_t2_tid, -1);
	remove_thread(p4_t1_tid, -1);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p6_t1_tid, p6_t1_pid, 0, p6_t1_vtid, p6_t1_vpid);
	ASSERT_EQ(p4_group->get_parent(), nullptr);

	thread_manager->get_thread_group_info(p3_t1_pid)->set_reaper(true);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p6_t1_tid, p6_t1_pid, 0, p6_t1_vtid, p6_t1_vpid);
}

/* A daemon detaches with a double fork. The middle process stays as a tombstone while the
 * daemon lives, and sinsp frees it when the daemon exits.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_tombstone_lives_as_long_as_its_children) {
	add_default_init_thread();
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	constexpr int64_t daemons = 100;
	const int64_t shell = 10;
	generate_clone_x_event(0, shell, shell, INIT_TID);

	std::vector<std::weak_ptr<thread_group_info>> tombstones;
	for(int64_t i = 0; i < daemons; i++) {
		const int64_t middle = 1000 + 2 * i;
		const int64_t daemon = middle + 1;
		generate_clone_x_event(0, middle, middle, shell);
		generate_clone_x_event(0, daemon, daemon, middle);
		tombstones.push_back(thread_manager->get_thread_group_info(middle));
		/* the kernel names init as the reaper */
		remove_thread(middle, INIT_TID);
	}

	for(int64_t i = 0; i < daemons; i++) {
		const int64_t middle = 1000 + 2 * i;
		ASSERT_MISSING_THREAD_INFO(middle, true);
		ASSERT_FALSE(thread_manager->get_thread_group_info(middle));
		ASSERT_FALSE(tombstones[i].expired());
		ASSERT_THREAD_INFO_PIDS(middle + 1, middle + 1, INIT_TID);
	}
	ASSERT_THREAD_CHILDREN(INIT_TID, daemons + 1, daemons + 1);

	for(int64_t i = 0; i < daemons; i++) {
		remove_thread(1000 + 2 * i + 1, INIT_TID);
		ASSERT_TRUE(tombstones[i].expired());
	}
}

/* The next clone of the child links it past a dead parent with a known reaper. This frees the
 * tombstone of the parent.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_child_event_skips_reaped_parent) {
	add_default_init_thread();
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	const int64_t middle = 1000;
	const int64_t daemon = 1001;
	generate_clone_x_event(0, middle, middle, INIT_TID);
	generate_clone_x_event(0, daemon, daemon, middle);
	std::weak_ptr<thread_group_info> tombstone = thread_manager->get_thread_group_info(middle);
	remove_thread(middle, INIT_TID);
	ASSERT_FALSE(tombstone.expired());

	/* An ordinary event does not change the link */
	generate_random_event(daemon);
	ASSERT_FALSE(tombstone.expired());

	/* the daemon forks a worker */
	generate_clone_x_event(daemon + 1, daemon, daemon, INIT_TID);
	ASSERT_TRUE(tombstone.expired());
	ASSERT_THREAD_INFO_PIDS(daemon, daemon, INIT_TID);
	auto daemon_tinfo = thread_manager->find_thread(daemon, true);
	ASSERT_EQ(daemon_tinfo->m_tginfo->get_parent(),
	          thread_manager->get_thread_group_info(INIT_PID));
}

/* The next execve of the child does the same. */
TEST_F(sinsp_with_test_input, THRD_TABLE_child_execve_skips_reaped_parent) {
	add_default_init_thread();
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	const int64_t middle = 1000;
	const int64_t daemon = 1001;
	generate_clone_x_event(0, middle, middle, INIT_TID);
	generate_clone_x_event(0, daemon, daemon, middle);
	std::weak_ptr<thread_group_info> tombstone = thread_manager->get_thread_group_info(middle);
	remove_thread(middle, INIT_TID);
	ASSERT_FALSE(tombstone.expired());

	generate_execve_enter_and_exit_event(0, daemon, daemon, daemon, INIT_TID);
	ASSERT_TRUE(tombstone.expired());
	ASSERT_THREAD_INFO_PIDS(daemon, daemon, INIT_TID);
}

/* The same is true for a parent whose reaper sinsp searched for, because the kernel did not
 * give it.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_child_event_skips_unreaped_parent) {
	add_default_init_thread();
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	const int64_t middle = 1000;
	const int64_t daemon = 1001;
	generate_clone_x_event(0, middle, middle, INIT_TID);
	generate_clone_x_event(0, daemon, daemon, middle);
	std::weak_ptr<thread_group_info> tombstone = thread_manager->get_thread_group_info(middle);
	remove_thread(middle, -1);

	generate_clone_x_event(daemon + 1, daemon, daemon, INIT_TID);
	ASSERT_TRUE(tombstone.expired());
	ASSERT_THREAD_INFO_PIDS(daemon, daemon, INIT_TID);
	ASSERT_EQ(thread_manager->find_thread(daemon, true)->m_tginfo->get_parent(),
	          thread_manager->get_thread_group_info(INIT_PID));
}

/* A process that dies after its parent, without a reaper from the kernel, links to the reaper
 * that sinsp finds. This frees the dead parent.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_unreaped_process_dying_after_its_parent_drops_it) {
	add_default_init_thread();
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	const int64_t a = 10;
	const int64_t b = 11;
	const int64_t c = 12;
	generate_clone_x_event(0, a, a, INIT_TID);
	generate_clone_x_event(0, b, b, a);
	generate_clone_x_event(0, c, c, b);
	std::weak_ptr<thread_group_info> a_tombstone = thread_manager->get_thread_group_info(a);
	auto b_group = thread_manager->get_thread_group_info(b);

	/* -1: the kernel did not give the reaper */
	remove_thread(a, -1);
	ASSERT_FALSE(a_tombstone.expired());
	remove_thread(b, -1);
	ASSERT_TRUE(a_tombstone.expired());
	ASSERT_EQ(b_group->get_parent(), thread_manager->get_thread_group_info(INIT_PID));
	ASSERT_THREAD_INFO_PIDS(c, c, INIT_TID);
}

/* A reaper from the kernel that is below the dying process ranks higher. For example, a tid was
 * reused after a lost exit. The link is refused, and sinsp searches for a reaper.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_reaper_below_the_dying_process_is_refused) {
	capture_parent_link_logs();
	DEFAULT_TREE

	const auto& thread_manager = m_inspector.m_thread_manager;
	auto p3_group = thread_manager->get_thread_group_info(p3_t1_pid);
	remove_thread(p3_t1_tid, p5_t1_tid);
	ASSERT_MISSING_THREAD_INFO(p3_t1_tid, true);

	ASSERT_EQ(count_parent_link_logs("Refused"), 1);
	ASSERT_EQ(p3_group->get_parent(), thread_manager->get_thread_group_info(INIT_PID));
	ASSERT_THREAD_GROUP_INFO(p5_t1_pid, 2, false, 2, 2);
	auto p6 = thread_manager->find_thread(p6_t1_tid, true);
	ASSERT_TRUE(p6->m_tginfo->chain_ends());
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, INIT_TID, p4_t1_vtid, p4_t1_vpid);
}

/* A reaper that is not above the dying process, but ranks lower, is linked. */
TEST_F(sinsp_with_test_input, THRD_TABLE_reaper_off_the_dying_process_chain_is_linked) {
	capture_parent_link_logs();
	DEFAULT_TREE

	remove_thread(p4_t2_tid, p1_t1_tid);
	remove_thread(p4_t1_tid, p1_t1_tid);
	ASSERT_MISSING_THREAD_INFO(p4_t1_tid, true);

	ASSERT_EQ(count_parent_link_logs("Refused"), 0);
	ASSERT_THREAD_GROUP_INFO(p1_t1_pid, 2, true, 2, 2);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p5_t1_tid, p5_t1_pid, p1_t1_tid, p5_t1_vtid, p5_t1_vpid);
}

/* The usual reaper, above the dying process, is linked. */
TEST_F(sinsp_with_test_input, THRD_TABLE_reaper_above_the_dying_process_is_linked) {
	capture_parent_link_logs();
	DEFAULT_TREE

	remove_thread(p3_t1_tid, INIT_TID);
	ASSERT_THREAD_INFO_PIDS_IN_CONTAINER(p4_t1_tid, p4_t1_pid, INIT_TID, p4_t1_vtid, p4_t1_vpid);
	ASSERT_EQ(count_parent_link_logs("Refused"), 0);
}

/* A process from /proc with a parent that is not in the table keeps the tid of the parent. When
 * the parent appears, the process links to it on its next execve.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_parent_known_later_links_on_execve) {
	capture_parent_link_logs();
	add_default_init_thread();
	const int64_t parent = 50;
	const int64_t child = 60;
	add_simple_thread(child, child, parent);
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	auto child_tinfo = thread_manager->find_thread(child, true);
	ASSERT_EQ(child_tinfo->m_tginfo->get_parent(), nullptr);
	ASSERT_EQ(child_tinfo->get_ptid(), parent);

	generate_clone_x_event(0, parent, parent, INIT_TID);
	ASSERT_EQ(child_tinfo->m_tginfo->get_parent(), nullptr);

	generate_execve_enter_and_exit_event(0, child, child, child, parent);
	ASSERT_EQ(count_parent_link_logs("Late"), 1);
	ASSERT_EQ(child_tinfo->m_tginfo->get_parent(), thread_manager->get_thread_group_info(parent));
	ASSERT_THREAD_INFO_PIDS(child, child, parent);
	ASSERT_EQ(thread_manager->get_ancestor_process(*child_tinfo, 2)->m_tid, INIT_TID);
}

/* The exception: the parent ranks as high, because its own parent is also unknown. */
TEST_F(sinsp_with_test_input, THRD_TABLE_parent_of_unknown_ancestry_is_not_linked_later) {
	capture_parent_link_logs();
	add_default_init_thread();
	const int64_t parent = 50;
	const int64_t child = 60;
	add_simple_thread(child, child, parent);
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	auto child_tinfo = thread_manager->find_thread(child, true);
	/* the parent of the parent, 40, is not in the table */
	generate_clone_x_event(0, parent, parent, 40);
	ASSERT_EQ(thread_manager->get_thread_group_info(parent)->get_rank(),
	          child_tinfo->m_tginfo->get_rank());

	generate_execve_enter_and_exit_event(0, child, child, child, parent);
	ASSERT_EQ(count_parent_link_logs("Late"), 0);
	ASSERT_EQ(count_parent_link_logs("Refused"), 1);
	ASSERT_EQ(child_tinfo->m_tginfo->get_parent(), nullptr);
	ASSERT_EQ(child_tinfo->get_ptid(), parent);

	/* A refused tid is not tried again */
	generate_execve_enter_and_exit_event(0, child, child, child, parent);
	ASSERT_EQ(count_parent_link_logs("Refused"), 1);
}

#ifdef _DEBUG
/* A shortcut (a direct link past dead parents) walks the chain of its group and then stores the
 * link. A relink can come in between. A relink that puts the target of the shortcut under the
 * group goes up in rank, so it is refused.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_relink_between_a_shortcut_walk_and_its_store) {
	add_default_init_thread();
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	const int64_t a = 10;
	const int64_t b = 11;
	const int64_t c = 12;
	generate_clone_x_event(0, a, a, INIT_TID);
	generate_clone_x_event(0, b, b, a);
	generate_clone_x_event(0, c, c, b);

	auto a_tinfo = thread_manager->find_thread(a, true);
	auto c_tinfo = thread_manager->find_thread(c, true);
	remove_thread(b, a);
	bool ran = false;
	bool relinked = true;
	thread_group_info::s_before_shortcut_store = [&] {
		if(!ran) {
			ran = true;
			/* Put a under c. The chain of c still leads to a, through the dead b */
			relinked = a_tinfo->m_tginfo->relink(c_tinfo->m_tginfo, c);
		}
	};
	generate_clone_x_event(1000, c, c, b);
	thread_group_info::s_before_shortcut_store = nullptr;

	ASSERT_TRUE(ran);
	ASSERT_FALSE(relinked);
	ASSERT_TRUE(a_tinfo->m_tginfo->chain_ends());
	ASSERT_TRUE(c_tinfo->m_tginfo->chain_ends());
	ASSERT_EQ(c_tinfo->m_tginfo->get_parent(), a_tinfo->m_tginfo);
	ASSERT_EQ(a_tinfo->m_tginfo->get_parent(), thread_manager->get_thread_group_info(INIT_PID));
}

/* If the link of the group itself is relinked in between, the relink wins and the shortcut is
 * not stored.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_shortcut_gives_way_to_a_relink_of_its_own_link) {
	add_default_init_thread();
	open_inspector();

	const auto& thread_manager = m_inspector.m_thread_manager;
	const int64_t a = 10;
	const int64_t b = 11;
	const int64_t c = 12;
	generate_clone_x_event(0, a, a, INIT_TID);
	generate_clone_x_event(0, b, b, a);
	generate_clone_x_event(0, c, c, b);
	remove_thread(b, a);

	auto c_tinfo = thread_manager->find_thread(c, true);
	bool ran = false;
	thread_group_info::s_before_shortcut_store = [&] {
		if(!ran) {
			ran = true;
			c_tinfo->m_tginfo->relink(thread_manager->get_thread_group_info(INIT_PID), INIT_TID);
		}
	};
	generate_clone_x_event(1000, c, c, b);
	thread_group_info::s_before_shortcut_store = nullptr;

	ASSERT_TRUE(ran);
	ASSERT_EQ(c_tinfo->m_tginfo->get_parent(), thread_manager->get_thread_group_info(INIT_PID));
	ASSERT_THREAD_INFO_PIDS(c, c, INIT_TID);
}
#endif

TEST_F(sinsp_with_test_input, THRD_TABLE_max_table_size) {
	const auto& thread_manager = m_inspector.m_thread_manager;
	thread_manager->set_max_thread_table_size(10000);

	add_default_init_thread();
	open_inspector();

	/* generate a new thread group with pid=20 */
	int64_t pid = 20;
	generate_clone_x_event(0, pid, pid, INIT_TID);

	/* Here we want to check that creating a number of threads grater
	 * than m_max_thread_table_size doesn't cause a crash.
	 */
	for(uint32_t i = 1; i < (thread_manager->get_max_thread_table_size() + 1000); i++) {
		/* we change only the tid */
		generate_clone_x_event(0, pid + i, pid, INIT_TID, PPM_CL_CLONE_THREAD);
	}

	/* We cannot create more than `m_max_thread_table_size`.
	 * We already have `init` so the final size of the group will be
	 * `m_max_thread_table_size -1`
	 */
	const int64_t thread_group_size = thread_manager->get_max_thread_table_size() - 1;
	ASSERT_THREAD_GROUP_INFO(pid, thread_group_size, false, thread_group_size, thread_group_size);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_many_threads_in_a_group) {
	add_default_init_thread();
	open_inspector();

	/* generate a new thread group with pid=20 */
	int64_t pid = 20;
	generate_clone_x_event(0, pid, pid, INIT_TID);

	/* put HUGE_THREAD_NUMBER threads into the group */
	for(auto i = 1; i < HUGE_THREAD_NUMBER; i++) {
		generate_clone_x_event(0, pid + i, pid, INIT_TID);
	}

	int64_t thread_group_size = HUGE_THREAD_NUMBER;
	ASSERT_THREAD_GROUP_INFO(pid, thread_group_size, false, thread_group_size, thread_group_size);

	/* Only `DEFAULT_DEAD_THREADS_THRESHOLD - 1` removal, we need another one */
	for(auto i = 0; i < (DEFAULT_DEAD_THREADS_THRESHOLD - 1); i++) {
		remove_thread(pid + i, 0);
	}

	/* we have DEFAULT_DEAD_THREADS_THRESHOLD-1 dead threads so we don't try to clean the expired
	 * ones */
	int64_t alive_threads = thread_group_size - (DEFAULT_DEAD_THREADS_THRESHOLD - 1);
	/* Please note that the main thread is not expired so `alive_threads+1` */
	ASSERT_THREAD_GROUP_INFO(20, alive_threads, false, thread_group_size, alive_threads + 1);

	/* remove a random thread and we should clean up the expired ones */
	remove_thread(145, 0);
	alive_threads--;

	/* When we call the decrement logic thread 145 is not dead */
	thread_group_size = alive_threads + 2;
	ASSERT_THREAD_GROUP_INFO(20, alive_threads, false, thread_group_size, alive_threads + 1);

	/* Now if we remove another thread the logic shouldn't be called. */
	remove_thread(146, 0);
	alive_threads--;

	/* thread_group_size doesn't change */
	ASSERT_THREAD_GROUP_INFO(20, alive_threads, false, thread_group_size, alive_threads + 1);

	/* remove all threads in the group */
	for(int i = 0; i <= HUGE_THREAD_NUMBER; i++) {
		remove_thread(pid + i, 0);
	}

	const auto& thread_manager = m_inspector.m_thread_manager;

	/* The thread group info should be removed */
	ASSERT_FALSE(thread_manager->get_thread_group_info(20));
	/* We should have only init */
	ASSERT_EQ(thread_manager->get_thread_count(), 1);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_add_and_remove_many_threads_in_a_group) {
	add_default_init_thread();
	open_inspector();

	/* generate a new thread group with pid=20 */
	int64_t pid = 20;
	generate_clone_x_event(0, pid, pid, INIT_TID);

	/* put HUGE_THREAD_NUMBER threads into the group and remove them immediately after */
	for(auto i = 1; i < HUGE_THREAD_NUMBER; i++) {
		generate_clone_x_event(0, pid + i, pid, INIT_TID);
		remove_thread(pid + i, 0);
	}

	/* How many times the logic will be called.
	 * The first time it is called is after `DEFAULT_DEAD_THREADS_THRESHOLD` dead threads.
	 * When it is called one thread of the dead ones is still not expired so all the next time
	 * the logic will be called after `DEFAULT_DEAD_THREADS_THRESHOLD-1` decrement.
	 * (HUGE_THREAD_NUMBER - DEFAULT_DEAD_THREADS_THRESHOLD -1) here we exclude:
	 * - `-1` the main thread since it never dies
	 * - `-DEFAULT_DEAD_THREADS_THRESHOLD` is the first time we call the logic. To compensate
	 *    this we will do `called_logic++` at the end.
	 */
	int called_logic = (HUGE_THREAD_NUMBER - DEFAULT_DEAD_THREADS_THRESHOLD - 1) /
	                   (DEFAULT_DEAD_THREADS_THRESHOLD - 1);
	called_logic++;
	int remaining_threads =
	        HUGE_THREAD_NUMBER - (called_logic * (DEFAULT_DEAD_THREADS_THRESHOLD - 1));

	/* we should have only the main thread alive */
	ASSERT_THREAD_GROUP_INFO(20, 1, false, remaining_threads, 1);

	/* main thread + init */
	ASSERT_EQ(m_inspector.m_thread_manager->get_thread_count(), 2);
}

/* A removed child stops being a child at once, for any number of children. */
TEST_F(sinsp_with_test_input, THRD_TABLE_many_children) {
	add_default_init_thread();
	open_inspector();

	int64_t tid = 20;
	for(auto i = 0; i < HUGE_THREAD_NUMBER; i++) {
		generate_clone_x_event(0, tid + i, tid + i, INIT_TID);
	}

	ASSERT_THREAD_CHILDREN(INIT_TID, HUGE_THREAD_NUMBER, HUGE_THREAD_NUMBER);

	constexpr int removed = 9;
	for(auto i = 0; i < removed; i++) {
		remove_thread(tid + i, 0);
	}

	int64_t alive_children = HUGE_THREAD_NUMBER - removed;
	ASSERT_THREAD_CHILDREN(INIT_TID, alive_children, alive_children);

	/* remove random thread */
	remove_thread(145, 0);
	alive_children--;
	ASSERT_THREAD_CHILDREN(INIT_TID, alive_children, alive_children);

	remove_thread(146, 0);
	alive_children--;
	ASSERT_THREAD_CHILDREN(INIT_TID, alive_children, alive_children);

	/* remove all threads */
	for(int i = 0; i <= HUGE_THREAD_NUMBER; i++) {
		remove_thread(tid + i, 0);
	}

	ASSERT_THREAD_CHILDREN(INIT_TID, 0, 0);
	/* Only init process */
	ASSERT_EQ(m_inspector.m_thread_manager->get_thread_count(), 1);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_add_and_remove_many_children) {
	add_default_init_thread();
	open_inspector();

	int64_t tid = 20;
	for(auto i = 0; i < HUGE_THREAD_NUMBER; i++) {
		generate_clone_x_event(0, tid + i, tid + i, INIT_TID);
		remove_thread(tid + i, 0);
	}

	ASSERT_THREAD_CHILDREN(INIT_TID, 0, 0);
	/* Only init process */
	ASSERT_EQ(m_inspector.m_thread_manager->get_thread_count(), 1);
}

TEST_F(sinsp_with_test_input, THRD_TABLE_proc_apid_ppid) {
	DEFAULT_TREE

	const auto& thread_manager = m_inspector.m_thread_manager;

	// Thread p5_t1_ptid is generated by p4_t2_tid, which is a thread
	// Retrieve it to check apid and ppid
	auto p5_t1_info = thread_manager->find_thread(p5_t1_tid, true).get();
	ASSERT_EQ(p5_t1_info->get_ptid(), p4_t2_tid);

	auto p4_t1_info = thread_manager->find_thread(p4_t1_tid, true).get();
	auto p5_t1_parent_info = m_inspector.m_thread_manager->get_ancestor_process(*p5_t1_info);
	ASSERT_EQ(p4_t1_info->m_pid, p5_t1_parent_info->m_pid);

	auto p3_t1_info = thread_manager->find_thread(p3_t1_tid, true).get();
	auto p5_t1_gparent_info = m_inspector.m_thread_manager->get_ancestor_process(*p5_t1_info, 2);
	ASSERT_EQ(p3_t1_info->m_pid, p5_t1_gparent_info->m_pid);
}

/* A process that sinsp knows only by a secondary thread still has its ancestors */
TEST_F(sinsp_with_test_input, THRD_TABLE_ancestors_of_a_process_without_its_main_thread) {
	add_default_init_thread();
	open_inspector();

	auto thread = m_inspector.get_threadinfo_factory().create();
	thread->m_tid = 71;
	thread->m_pid = 70;
	thread->set_ptid(INIT_TID);
	thread->m_comm = "worker";
	m_inspector.m_thread_manager->add_thread(std::move(thread), true);

	auto evt = generate_random_event(71);
	ASSERT_EQ(get_field_as_string(evt, "proc.pname"), "init");
	ASSERT_EQ(get_field_as_string(evt, "proc.aname[1]"), "init");
	ASSERT_EQ(get_field_as_string(evt, "proc.aname"), "init");
	ASSERT_EQ(get_field_as_string(evt, "proc.apid[1]"), "1");
	ASSERT_TRUE(eval_filter(evt, "proc.aname = init"));
	ASSERT_TRUE(eval_filter(evt, "proc.apid = 1"));
}

/* A capture file keeps the state of the threads that the savefile format has room for */
TEST_F(sinsp_with_test_input, THRD_TABLE_capture_file_keeps_thread_state) {
	add_default_init_thread();
	open_inspector();

	auto init = m_inspector.m_thread_manager->find_thread(INIT_TID, true);
	init->m_pidns_init_start_ts = 11;
	init->m_tty = 12;
	init->m_cap_inheritable = 13;
	init->m_cap_permitted = 14;
	init->m_cap_effective = 15;
	init->m_exe_writable = true;
	init->m_exe_upper_layer = true;
	init->m_exe_lower_layer = true;
	init->m_exe_from_memfd = true;
	init->m_exe_ino = 16;
	init->m_exe_ino_ctime = 17;
	init->m_exe_ino_mtime = 18;

	const char* path = "thread_state.scap";
	auto dumper = sinsp_dumper();
	dumper.open(&m_inspector, path, false);
	dumper.close();

	sinsp replay;
	replay.open_savefile(path);
	auto loaded = replay.m_thread_manager->find_thread(INIT_TID, true);
	ASSERT_NE(loaded, nullptr);
	EXPECT_EQ(loaded->m_pidns_init_start_ts, 11);
	EXPECT_EQ(loaded->m_tty, 12);
	EXPECT_EQ(loaded->m_cap_inheritable, 13);
	EXPECT_EQ(loaded->m_cap_permitted, 14);
	EXPECT_EQ(loaded->m_cap_effective, 15);
	EXPECT_TRUE(loaded->m_exe_writable);
	EXPECT_TRUE(loaded->m_exe_upper_layer);
	EXPECT_TRUE(loaded->m_exe_lower_layer);
	EXPECT_TRUE(loaded->m_exe_from_memfd);
	EXPECT_EQ(loaded->m_exe_ino, 16);
	EXPECT_EQ(loaded->m_exe_ino_ctime, 17);
	EXPECT_EQ(loaded->m_exe_ino_mtime, 18);
	replay.close();
	remove(path);
}

/* A CLONE_FILES thread from the /proc scan shares the fd table of its process, also when its
 * tid is lower than the tid of its main thread (after a pid wrap).
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_proc_scan_thread_shares_the_fd_table_of_its_process) {
	add_default_init_thread();
	constexpr int64_t processes = 16;
	for(int64_t i = 0; i < processes; i++) {
		const int64_t pid = 100 + 10 * i;
		add_thread(create_threadinfo(pid,
		                             pid,
		                             INIT_TID,
		                             pid,
		                             pid,
		                             pid,
		                             "proc",
		                             "/bin/proc",
		                             "/bin/proc",
		                             increasing_ts(),
		                             0,
		                             0,
		                             {},
		                             0,
		                             {},
		                             "/"),
		           {});
		auto thread = create_threadinfo(pid - 1,
		                                pid,
		                                INIT_TID,
		                                pid,
		                                pid - 1,
		                                pid,
		                                "proc",
		                                "/bin/proc",
		                                "/bin/proc",
		                                increasing_ts(),
		                                0,
		                                0,
		                                {},
		                                0,
		                                {},
		                                "/");
		thread.flags = PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES;
		add_thread(thread, {});
	}
	open_inspector();

	for(int64_t i = 0; i < processes; i++) {
		const int64_t pid = 100 + 10 * i;
		auto main_thread = m_inspector.m_thread_manager->find_thread(pid, true);
		auto thread = m_inspector.m_thread_manager->find_thread(pid - 1, true);
		ASSERT_NE(main_thread, nullptr);
		ASSERT_NE(thread, nullptr);
		EXPECT_EQ(main_thread->get_fd_table(), thread->get_fd_table()) << "pid " << pid;
	}
}

/* The scan normalizes each socket once, though every thread of the process sees the table. A
 * socket on a server port gets its ends swapped and the server role. A second pass would see the
 * client port at the local end, and add the client role.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_proc_scan_fixes_a_shared_socket_once) {
	add_default_init_thread();
	const auto task = [this](int64_t tid, uint32_t flags) {
		auto tinfo = create_threadinfo(tid,
		                               100,
		                               INIT_TID,
		                               100,
		                               tid,
		                               100,
		                               "server",
		                               "/bin/server",
		                               "/bin/server",
		                               increasing_ts(),
		                               0,
		                               0,
		                               {},
		                               0,
		                               {},
		                               "/");
		tinfo.flags = flags;
		return tinfo;
	};
	constexpr uint16_t server_port = 8080;
	constexpr uint16_t client_port = 40000;
	scap_fdinfo listening{};
	listening.fd = 3;
	listening.type = SCAP_FD_IPV4_SERVSOCK;
	listening.info.ipv4serverinfo.ip = 0x0100007f;
	listening.info.ipv4serverinfo.port = server_port;
	listening.info.ipv4serverinfo.l4proto = SCAP_L4_TCP;
	// /proc reports an accepted connection with the local end first.
	scap_fdinfo accepted{};
	accepted.fd = 4;
	accepted.type = SCAP_FD_IPV4_SOCK;
	accepted.info.ipv4info.sip = 0x0100007f;
	accepted.info.ipv4info.dip = 0x0200007f;
	accepted.info.ipv4info.sport = server_port;
	accepted.info.ipv4info.dport = client_port;
	accepted.info.ipv4info.l4proto = SCAP_L4_TCP;
	constexpr uint32_t sharing_thread = PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES;
	add_thread(task(100, 0), {listening, accepted});
	add_thread(task(101, sharing_thread), {});
	add_thread(task(102, sharing_thread), {});
	open_inspector();

	auto main_thread = m_inspector.m_thread_manager->find_thread(100, true);
	ASSERT_NE(main_thread, nullptr);
	const auto* socket = main_thread->get_fdtable().find(4);
	ASSERT_NE(socket, nullptr);
	EXPECT_TRUE(socket->is_role_server());
	EXPECT_FALSE(socket->is_role_client());
	EXPECT_EQ(socket->m_sockinfo.m_ipv4info.m_fields.m_sport, client_port);
	EXPECT_EQ(socket->m_sockinfo.m_ipv4info.m_fields.m_dport, server_port);
}

namespace {
scap_fdinfo scap_file(int64_t fd, const char* name) {
	scap_fdinfo fdinfo{};
	fdinfo.fd = fd;
	fdinfo.ino = 100 + fd;
	fdinfo.type = SCAP_FD_FILE_V2;
	fdinfo.info.regularinfo.open_flags = PPM_O_RDONLY;
	strlcpy(fdinfo.info.regularinfo.fname, name, sizeof(fdinfo.info.regularinfo.fname));
	return fdinfo;
}
}  // namespace

/* An on-demand /proc lookup can find a thread before its main thread. The main thread adopts the
 * table of the threads that share files when it joins, so the fds known through either stay in
 * one table.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_main_thread_found_after_its_thread_shares_its_table) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto task = [this](int64_t tid, uint32_t flags) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 70;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "worker";
		thread->m_flags = flags;
		return thread;
	};

	manager.add_thread(task(71, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES), true);
	auto thread = manager.find_thread(71, true);
	ASSERT_NE(thread, nullptr);
	manager.add_thread_fd_from_scap(*thread, scap_file(5, "/tmp/thread"), false);

	// An fd that the main thread holds when it joins is an fd of the process too.
	auto main_task = task(70, 0);
	main_task->get_fdtable().add(4, m_inspector.get_fdinfo_factory().create());
	manager.add_thread(std::move(main_task), true);
	auto main_thread = manager.find_thread(70, true);
	ASSERT_NE(main_thread, nullptr);
	manager.add_thread_fd_from_scap(*main_thread, scap_file(3, "/tmp/process"), false);

	EXPECT_EQ(main_thread->get_fd_table(), thread->get_fd_table());
	EXPECT_NE(thread->get_fdtable().find(3), nullptr);
	EXPECT_NE(thread->get_fdtable().find(4), nullptr);
	EXPECT_NE(thread->get_fdtable().find(5), nullptr);
}

/* A thread without CLONE_FILES keeps a table that nobody adopts, also when it is the first thread
 * of its group that sinsp finds.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_a_table_of_its_own_is_not_shared) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto task = [this](int64_t tid, uint32_t flags) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 80;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "worker";
		thread->m_flags = flags;
		return thread;
	};

	manager.add_thread(task(81, PPM_CL_CLONE_THREAD), true);
	auto own_table = manager.find_thread(81, true);
	ASSERT_NE(own_table, nullptr);
	manager.add_thread_fd_from_scap(*own_table, scap_file(6, "/tmp/own"), false);

	manager.add_thread(task(82, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES), true);
	manager.add_thread(task(80, 0), true);
	auto sharing = manager.find_thread(82, true);
	auto main_thread = manager.find_thread(80, true);
	ASSERT_NE(sharing, nullptr);
	ASSERT_NE(main_thread, nullptr);

	EXPECT_NE(sharing->get_fd_table(), own_table->get_fd_table());
	EXPECT_EQ(main_thread->get_fd_table(), sharing->get_fd_table());
	EXPECT_EQ(sharing->get_fdtable().find(6), nullptr);
	EXPECT_NE(own_table->get_fdtable().find(6), nullptr);
}

/* A table reads mount information through a live thread that holds it. When that thread leaves,
 * the lookup moves to another thread of the table.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_fd_table_lookup_moves_to_a_live_holder) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto add = [&](int64_t tid, uint32_t flags) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 70;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "proc";
		thread->m_flags = flags;
		thread->get_fdtable().set_tid(tid);
		manager.add_thread(std::move(thread), true);
	};
	// The thread comes first, so the table reads through it.
	add(71, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES);
	add(70, 0);
	auto main_thread = manager.find_thread(70, true);
	ASSERT_NE(main_thread, nullptr);
	EXPECT_EQ(main_thread->get_fdtable().get_tid(), 71);

	manager.remove_thread(71);
	EXPECT_EQ(main_thread->get_fdtable().get_tid(), 70);
}

/* A removed thread that a caller still holds gives its table to nobody. Here the group lives on
 * with a thread that has a table of its own, and the main thread that sinsp finds later starts
 * with a table of its own, not with the table that sinsp already reported as erased.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_a_held_removed_thread_gives_no_table) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto add = [&](int64_t tid, uint32_t flags) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 600;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "proc";
		thread->m_flags = flags;
		manager.add_thread(std::move(thread), true);
	};
	add(601, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES);
	add(603, PPM_CL_CLONE_THREAD);
	const auto held = manager.find_thread(601, true);
	ASSERT_NE(held, nullptr);
	manager.add_thread_fd_from_scap(*held, scap_file(3, "/tmp/file"), false);
	manager.remove_thread(601);

	add(600, 0);
	auto main_thread = manager.find_thread(600, true);
	ASSERT_NE(main_thread, nullptr);
	EXPECT_NE(main_thread->get_fd_table(), held->get_fd_table());
	EXPECT_EQ(main_thread->get_fdtable().find(3), nullptr);
}

/* A refresh adds the threads of a known process again. The main thread brings a fresh snapshot of
 * the fds, and an fd that closed since the last scan is not in it. */
TEST_F(sinsp_with_test_input, THRD_TABLE_a_refreshed_main_thread_keeps_its_fresh_fds) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto add = [&](int64_t tid, uint32_t flags) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 600;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "proc";
		thread->m_flags = flags;
		manager.add_thread(std::move(thread), true);
		return manager.find_thread(tid, true);
	};
	const auto old_main = add(600, 0);
	ASSERT_NE(old_main, nullptr);
	manager.add_thread_fd_from_scap(*old_main, scap_file(3, "/tmp/open"), false);
	manager.add_thread_fd_from_scap(*old_main, scap_file(4, "/tmp/closed"), false);
	const auto worker = add(601, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES);
	ASSERT_NE(worker, nullptr);
	ASSERT_EQ(worker->get_fd_table(), old_main->get_fd_table());

	// The refresh: the main thread first, with the fds that are still open, then its thread.
	const auto main_thread = add(600, 0);
	ASSERT_NE(main_thread, nullptr);
	ASSERT_NE(main_thread, old_main);
	manager.add_thread_fd_from_scap(*main_thread, scap_file(3, "/tmp/open"), false);
	EXPECT_NE(main_thread->get_fdtable().find(3), nullptr);
	EXPECT_EQ(main_thread->get_fdtable().find(4), nullptr);
	// The thread that shared the old table shares the fresh one, also before its own refresh.
	EXPECT_EQ(worker->get_fd_table(), main_thread->get_fd_table());

	const auto refreshed_worker = add(601, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES);
	ASSERT_NE(refreshed_worker, nullptr);
	EXPECT_EQ(refreshed_worker->get_fd_table(), main_thread->get_fd_table());
	EXPECT_EQ(main_thread->get_fdtable().find(4), nullptr);
}

/* A lookup can replace the entry of a leader that became a zombie. The threads that shared the old
 * table share the fresh one, and it reads mount information through one of them. */
TEST_F(sinsp_with_test_input, THRD_TABLE_a_refreshed_zombie_leader_reads_through_a_live_thread) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto add = [&](int64_t tid, uint32_t flags) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 700;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "proc";
		thread->m_flags = flags;
		thread->get_fdtable().set_tid(tid);
		manager.add_thread(std::move(thread), true);
		return manager.find_thread(tid, true);
	};
	ASSERT_NE(add(700, 0), nullptr);
	const auto worker = add(701, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES);
	ASSERT_NE(worker, nullptr);

	const auto zombie = add(700, PPM_CL_CLOSED);
	ASSERT_NE(zombie, nullptr);
	ASSERT_TRUE(zombie->is_dead());
	EXPECT_EQ(worker->get_fd_table(), zombie->get_fd_table());
	EXPECT_EQ(zombie->get_fdtable().get_tid(), 701);
}

/* A full refresh adds every thread first and joins the groups at the end. A thread that exited
 * without an event stays in the table with the old table of the process, and the main thread
 * does not take that table. */
TEST_F(sinsp_with_test_input, THRD_TABLE_a_full_refresh_ignores_the_table_of_a_stale_thread) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto add = [&](int64_t tid, uint32_t flags, bool deps) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 600;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "proc";
		thread->m_flags = flags;
		manager.add_thread(std::move(thread), deps);
		return manager.find_thread(tid, true);
	};
	const auto old_main = add(600, 0, true);
	ASSERT_NE(old_main, nullptr);
	manager.add_thread_fd_from_scap(*old_main, scap_file(3, "/tmp/open"), false);
	manager.add_thread_fd_from_scap(*old_main, scap_file(4, "/tmp/closed"), false);
	add(601, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES, true);
	const auto stale = add(602, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES, true);
	ASSERT_NE(stale, nullptr);
	ASSERT_EQ(stale->get_fd_table(), old_main->get_fd_table());

	// The refresh: thread 602 exited, so the scan does not find it.
	m_inspector.on_proc_table_refresh_start();
	const auto main_thread = add(600, 0, false);
	ASSERT_NE(main_thread, nullptr);
	manager.add_thread_fd_from_scap(*main_thread, scap_file(3, "/tmp/open"), false);
	const auto worker = add(601, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES, false);
	ASSERT_NE(worker, nullptr);
	m_inspector.on_proc_table_refresh_end();

	EXPECT_NE(main_thread->get_fdtable().find(3), nullptr);
	EXPECT_EQ(main_thread->get_fdtable().find(4), nullptr);
	EXPECT_EQ(worker->get_fd_table(), main_thread->get_fd_table());
	EXPECT_EQ(stale->get_fd_table(), main_thread->get_fd_table());
}

/* A nodriver scan keeps the entry of a known thread. That entry is already in its group, but the
 * scan found it again, so it is not stale: a thread that started since the last scan adopts its
 * table. */
TEST_F(sinsp_with_test_input, THRD_TABLE_a_full_refresh_shares_the_table_of_a_kept_thread) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto add = [&](int64_t tid, uint32_t flags, bool deps) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 600;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "proc";
		thread->m_flags = flags;
		manager.add_thread(std::move(thread), deps);
		return manager.find_thread(tid, true);
	};
	const auto main_thread = add(600, 0, true);
	ASSERT_NE(main_thread, nullptr);
	manager.add_thread_fd_from_scap(*main_thread, scap_file(3, "/tmp/open"), false);

	// The refresh: the scan keeps the entry of the main thread, and finds a new thread.
	m_inspector.on_proc_table_refresh_start();
	manager.on_thread_scanned(600);
	manager.on_thread_scanned(601);
	const auto worker = add(601, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES, false);
	ASSERT_NE(worker, nullptr);
	m_inspector.on_proc_table_refresh_end();

	ASSERT_EQ(manager.find_thread(600, true), main_thread);
	EXPECT_EQ(worker->get_fd_table(), main_thread->get_fd_table());
	EXPECT_NE(worker->get_fdtable().find(3), nullptr);
}

namespace {
/* Records the (tid, fd) pairs that sinsp reports as erased */
class erased_fds_observer : public sinsp_observer {
public:
	std::vector<std::pair<int64_t, int64_t>> m_erased;

	void on_erase_fd(erase_fd_params* params) override {
		m_erased.emplace_back(params->m_tinfo->m_tid, params->m_fd);
	}
	void on_read(sinsp_evt*, int64_t, int64_t, const sinsp_fdinfo*, const char*, uint32_t, uint32_t)
	        override {}
	void on_write(sinsp_evt*,
	              int64_t,
	              int64_t,
	              const sinsp_fdinfo*,
	              const char*,
	              uint32_t,
	              uint32_t) override {}
	void on_sendfile(sinsp_evt*, int64_t, uint32_t) override {}
	void on_connect(sinsp_evt*, uint8_t*) override {}
	void on_accept(sinsp_evt*, int64_t, uint8_t*, sinsp_fdinfo*) override {}
	void on_file_open(sinsp_evt*, const std::string&, uint32_t) override {}
	void on_error(sinsp_evt*) override {}
	void on_socket_shutdown(sinsp_evt*) override {}
	void on_execve(sinsp_evt*) override {}
	void on_clone(sinsp_evt*, sinsp_threadinfo*, int64_t) override {}
	void on_bind(sinsp_evt*) override {}
	void on_socket_status_changed(sinsp_evt*) override {}
};
}  // namespace

/* sinsp reports the fds of a table as erased when the last thread that holds the table leaves:
 * a thread with a table of its own when it exits, and the table of the process when the process
 * ends, whichever thread exits last.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_every_fd_table_is_reported_erased_once) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto add = [&](int64_t tid, int64_t pid, uint32_t flags, int64_t fd) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = pid;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "proc";
		thread->m_flags = flags;
		manager.add_thread(std::move(thread), true);
		if(fd >= 0) {
			auto added = manager.find_thread(tid, true);
			ASSERT_NE(added, nullptr);
			manager.add_thread_fd_from_scap(*added, scap_file(fd, "/tmp/file"), false);
		}
	};
	constexpr uint32_t thread = PPM_CL_CLONE_THREAD;
	constexpr uint32_t sharing_thread = PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES;
	// Process 100: a thread with a table of its own exits first.
	add(100, 100, 0, 3);
	add(101, 100, sharing_thread, -1);
	add(102, 100, thread, 7);
	// Process 200: the thread with a table of its own exits last.
	add(200, 200, 0, 4);
	add(201, 200, thread, 8);

	erased_fds_observer observer;
	m_inspector.set_observer(&observer);
	using erased = std::vector<std::pair<int64_t, int64_t>>;

	manager.remove_thread(102);
	EXPECT_EQ(observer.m_erased, (erased{{102, 7}}));
	manager.remove_thread(100);
	EXPECT_EQ(observer.m_erased, (erased{{102, 7}}));
	manager.remove_thread(101);
	EXPECT_EQ(observer.m_erased, (erased{{102, 7}, {101, 3}}));

	observer.m_erased.clear();
	manager.remove_thread(200);
	EXPECT_EQ(observer.m_erased, erased{});
	manager.remove_thread(201);
	EXPECT_EQ(observer.m_erased, (erased{{201, 8}, {200, 4}}));
	m_inspector.set_observer(nullptr);
}

/* A removed thread can live on while someone holds it, but it no longer holds its fd table. Here
 * the group lives on with a thread that has a table of its own, so the shared table is reported
 * when its last thread in the thread table leaves.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_a_held_removed_thread_does_not_keep_its_table) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto add = [&](int64_t tid, uint32_t flags) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 500;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "proc";
		thread->m_flags = flags;
		manager.add_thread(std::move(thread), true);
	};
	// No main thread 500.
	add(501, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES);
	add(502, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES);
	add(503, PPM_CL_CLONE_THREAD);
	auto first = manager.find_thread(501, true);
	ASSERT_NE(first, nullptr);
	manager.add_thread_fd_from_scap(*first, scap_file(3, "/tmp/file"), false);

	erased_fds_observer observer;
	m_inspector.set_observer(&observer);
	using erased = std::vector<std::pair<int64_t, int64_t>>;

	manager.remove_thread(501);
	EXPECT_EQ(observer.m_erased, erased{});
	// `first` still holds the removed thread.
	manager.remove_thread(502);
	EXPECT_EQ(observer.m_erased, (erased{{502, 3}}));
	m_inspector.set_observer(nullptr);
}

/* Without automatic purging, every thread of a process can be dead before sinsp removes the
 * first one. The table of the process is reported once, when the group dies.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_a_table_is_reported_once_after_its_threads_died) {
	add_default_init_thread();
	open_inspector();
	auto& manager = *m_inspector.m_thread_manager;
	const auto add = [&](int64_t tid, uint32_t flags) {
		auto thread = m_inspector.get_threadinfo_factory().create();
		thread->m_tid = tid;
		thread->m_pid = 400;
		thread->set_ptid(INIT_TID);
		thread->m_comm = "proc";
		thread->m_flags = flags;
		manager.add_thread(std::move(thread), true);
	};
	constexpr uint32_t sharing_thread = PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES;
	add(400, 0);
	add(401, sharing_thread);
	add(402, sharing_thread);
	add(403, sharing_thread);
	auto main_thread = manager.find_thread(400, true);
	ASSERT_NE(main_thread, nullptr);
	manager.add_thread_fd_from_scap(*main_thread, scap_file(9, "/tmp/file"), false);
	for(const int64_t tid : {400, 401, 402, 403}) {
		auto thread = manager.find_thread(tid, true);
		ASSERT_NE(thread, nullptr);
		thread->m_tginfo->decrement_thread_count();
		thread->set_dead();
	}

	erased_fds_observer observer;
	m_inspector.set_observer(&observer);
	using erased = std::vector<std::pair<int64_t, int64_t>>;

	for(const int64_t tid : {400, 401, 402, 403}) {
		manager.remove_thread(tid);
	}
	EXPECT_EQ(observer.m_erased, (erased{{400, 9}}));
	m_inspector.set_observer(nullptr);
}

/* The /proc scan reports a zombie leader as closed. The leader stays as the owner of the table of
 * its process, but it does not count as alive: the group dies with its last live thread.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_proc_scan_zombie_leader_is_not_alive) {
	add_default_init_thread();
	const auto task = [this](int64_t tid, uint32_t flags) {
		auto tinfo = create_threadinfo(tid,
		                               100,
		                               INIT_TID,
		                               100,
		                               tid,
		                               100,
		                               "proc",
		                               "/bin/proc",
		                               "/bin/proc",
		                               increasing_ts(),
		                               0,
		                               0,
		                               {},
		                               0,
		                               {},
		                               "/");
		tinfo.flags = flags;
		return tinfo;
	};
	add_thread(task(100, PPM_CL_CLOSED), {scap_file(3, "/tmp/process")});
	add_thread(task(101, PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES), {});
	open_inspector();

	auto& manager = *m_inspector.m_thread_manager;
	auto leader = manager.find_thread(100, true);
	auto thread = manager.find_thread(101, true);
	ASSERT_NE(leader, nullptr);
	ASSERT_NE(thread, nullptr);
	EXPECT_TRUE(leader->is_dead());
	EXPECT_EQ(thread->m_tginfo->get_thread_count(), 1);
	EXPECT_EQ(leader->get_fd_table(), thread->get_fd_table());
	// The mount lookup goes through the live thread.
	EXPECT_EQ(thread->get_fdtable().get_tid(), 101);

	erased_fds_observer observer;
	m_inspector.set_observer(&observer);
	using erased = std::vector<std::pair<int64_t, int64_t>>;
	leader.reset();
	thread.reset();
	manager.remove_thread(101);
	EXPECT_EQ(observer.m_erased, (erased{{101, 3}}));
	EXPECT_EQ(manager.find_thread(100, true), nullptr);
	m_inspector.set_observer(nullptr);
}

/* The scan and a capture file keep every fd table: the table of a thread without CLONE_FILES,
 * and the table of a group without its main thread.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_proc_scan_and_capture_file_keep_every_fd_table) {
	add_default_init_thread();
	const auto task = [this](int64_t tid, int64_t pid, uint32_t flags) {
		auto tinfo = create_threadinfo(tid,
		                               pid,
		                               INIT_TID,
		                               pid,
		                               tid,
		                               pid,
		                               "proc",
		                               "/bin/proc",
		                               "/bin/proc",
		                               increasing_ts(),
		                               0,
		                               0,
		                               {},
		                               0,
		                               {},
		                               "/");
		tinfo.flags = flags;
		return tinfo;
	};
	const auto file = [](int64_t fd, const char* name) {
		scap_fdinfo fdinfo{};
		fdinfo.fd = fd;
		fdinfo.ino = 100 + fd;
		fdinfo.type = SCAP_FD_FILE_V2;
		fdinfo.info.regularinfo.open_flags = PPM_O_RDONLY;
		strlcpy(fdinfo.info.regularinfo.fname, name, sizeof(fdinfo.info.regularinfo.fname));
		return fdinfo;
	};
	constexpr uint32_t thread = PPM_CL_CLONE_THREAD;
	constexpr uint32_t sharing_thread = PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES;
	add_thread(task(100, 100, 0), {file(3, "/tmp/process")});
	add_thread(task(101, 100, thread), {file(4, "/tmp/thread")});
	// No main thread 200. The thread without fds comes first in tid order.
	add_thread(task(201, 200, sharing_thread), {});
	add_thread(task(202, 200, sharing_thread), {file(5, "/tmp/group")});
	open_inspector();

	const auto check = [](sinsp& inspector) {
		auto main_thread = inspector.m_thread_manager->find_thread(100, true);
		auto own_table = inspector.m_thread_manager->find_thread(101, true);
		auto first = inspector.m_thread_manager->find_thread(201, true);
		auto second = inspector.m_thread_manager->find_thread(202, true);
		ASSERT_NE(main_thread, nullptr);
		ASSERT_NE(own_table, nullptr);
		ASSERT_NE(first, nullptr);
		ASSERT_NE(second, nullptr);

		ASSERT_NE(main_thread->get_fdtable().find(3), nullptr);
		EXPECT_EQ(own_table->get_fdtable().find(3), nullptr);
		ASSERT_NE(own_table->get_fdtable().find(4), nullptr);
		EXPECT_EQ(own_table->get_fdtable().find(4)->m_name, "/tmp/thread");

		EXPECT_EQ(first->get_fd_table(), second->get_fd_table());
		ASSERT_NE(first->get_fdtable().find(5), nullptr);
		EXPECT_EQ(first->get_fdtable().find(5)->m_name, "/tmp/group");
	};
	check(m_inspector);

	const char* path = "every_fd_table.scap";
	auto dumper = sinsp_dumper();
	dumper.open(&m_inspector, path, false);
	dumper.close();

	sinsp replay;
	replay.open_savefile(path);
	check(replay);
	replay.close();
	remove(path);
}

/* A parent link can join a thread of a group before the thread that holds the fds of the group:
 * here process 300 links to the thread 201 of a group without its main thread. The thread with
 * the fds still keeps them when it adopts the table of the first thread, in the scan and in a
 * capture file.
 */
TEST_F(sinsp_with_test_input, THRD_TABLE_proc_scan_keeps_fds_of_a_thread_after_a_parent_link) {
	add_default_init_thread();
	const auto task = [this](int64_t tid, int64_t pid, int64_t ptid, uint32_t flags) {
		auto tinfo = create_threadinfo(tid,
		                               pid,
		                               ptid,
		                               pid,
		                               tid,
		                               pid,
		                               "proc",
		                               "/bin/proc",
		                               "/bin/proc",
		                               increasing_ts(),
		                               0,
		                               0,
		                               {},
		                               0,
		                               {},
		                               "/");
		tinfo.flags = flags;
		return tinfo;
	};
	constexpr uint32_t sharing_thread = PPM_CL_CLONE_THREAD | PPM_CL_CLONE_FILES;
	// No main thread 200. The thread without fds is the parent of process 300.
	add_thread(task(201, 200, INIT_TID, sharing_thread), {});
	add_thread(task(202, 200, INIT_TID, sharing_thread), {scap_file(5, "/tmp/group")});
	add_thread(task(300, 300, 201, 0), {});
	open_inspector();

	const auto check = [](sinsp& inspector) {
		auto first = inspector.m_thread_manager->find_thread(201, true);
		auto second = inspector.m_thread_manager->find_thread(202, true);
		ASSERT_NE(first, nullptr);
		ASSERT_NE(second, nullptr);
		EXPECT_EQ(first->get_fd_table(), second->get_fd_table());
		ASSERT_NE(second->get_fdtable().find(5), nullptr);
		EXPECT_EQ(second->get_fdtable().find(5)->m_name, "/tmp/group");
	};
	check(m_inspector);

	const char* path = "parent_link_fd_table.scap";
	auto dumper = sinsp_dumper();
	dumper.open(&m_inspector, path, false);
	dumper.close();

	sinsp replay;
	replay.open_savefile(path);
	check(replay);
	replay.close();
	remove(path);
}
