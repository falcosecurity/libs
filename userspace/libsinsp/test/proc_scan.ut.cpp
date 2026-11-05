// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2026 The Falco Authors.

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

// Tests of the /proc scan against real processes: each test forks a process in a known state and
// opens a nodriver inspector with a full scan.

#include <gtest/gtest.h>
#include <test/gtest_compat.h>

#include <libscap/scap_config.h>
#include <libsinsp/sinsp.h>

#if defined(__linux__) && defined(HAS_ENGINE_NODRIVER)

#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <fstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

// Open on /dev/null in every scan target, in the table of the process.
constexpr int s_process_fd = 345;
// Open on /dev/zero by a thread after it unshares its files, in its own table only.
constexpr int s_thread_fd = 346;

int s_report_fd = -1;

// Reported instead of a tid by a thread that unshare() refused, for example by a seccomp profile.
constexpr pid_t s_unshare_refused = -1;

[[noreturn]] void report_and_wait(const pid_t tid) {
	if(write(s_report_fd, &tid, sizeof(tid)) != sizeof(tid)) {
		_exit(1);
	}
	for(;;) {
		pause();
	}
}

void* report_tid_and_wait(void*) {
	report_and_wait(static_cast<pid_t>(syscall(SYS_gettid)));
}

void* unshare_open_report_tid_and_wait(void* arg) {
	if(unshare(CLONE_FILES) != 0) {
		report_and_wait(s_unshare_refused);
	}
	const int fd = open("/dev/zero", O_RDONLY);
	if(fd < 0 || dup2(fd, s_thread_fd) < 0) {
		_exit(1);
	}
	return report_tid_and_wait(arg);
}

// Kills and reaps a forked child when it goes away. As a member of a test fixture, it does that
// also when the constructor of the fixture throws.
struct child_process {
	pid_t pid = -1;
	~child_process() {
		if(pid > 0) {
			kill(pid, SIGKILL);
			waitpid(pid, nullptr, 0);
		}
	}
};

// A process for the scan to find, with `threads` threads besides the leader. The first
// `unsharing_threads` of them unshare their files. If `leader_exits`, the leader exits once the
// threads run, and stays a zombie until they exit.
class scan_target {
public:
	scan_target(int threads, bool leader_exits, int unsharing_threads = 0) {
		int report[2];
		if(pipe(report) != 0) {
			throw std::runtime_error("pipe failed");
		}
		m_child.pid = fork();
		if(m_child.pid < 0) {
			close(report[0]);
			close(report[1]);
			throw std::runtime_error("fork failed");
		}
		if(m_child.pid == 0) {
			close(report[0]);
			run(report[1], threads, leader_exits, unsharing_threads);
		}
		close(report[1]);
		for(int i = 0; i < threads; i++) {
			pid_t tid;
			if(read(report[0], &tid, sizeof(tid)) != sizeof(tid)) {
				break;
			}
			if(tid == s_unshare_refused) {
				m_unshare_refused = true;
				continue;
			}
			m_tids.push_back(tid);
		}
		close(report[0]);
		if(leader_exits) {
			wait_for_zombie_leader();
		}
	}

	scan_target(const scan_target&) = delete;
	scan_target& operator=(const scan_target&) = delete;

	pid_t pid() const { return m_child.pid; }
	const std::vector<pid_t>& tids() const { return m_tids; }
	// Whether unshare(CLONE_FILES) failed in a thread. That thread is not in tids().
	bool unshare_refused() const { return m_unshare_refused; }

private:
	[[noreturn]] static void run(int report_fd,
	                             int threads,
	                             bool leader_exits,
	                             int unsharing_threads) {
		const int fd = open("/dev/null", O_RDONLY);
		if(fd < 0 || dup2(fd, s_process_fd) < 0) {
			_exit(1);
		}
		s_report_fd = report_fd;
		for(int i = 0; i < threads; i++) {
			pthread_t thread;
			const auto start =
			        i < unsharing_threads ? unshare_open_report_tid_and_wait : report_tid_and_wait;
			if(pthread_create(&thread, nullptr, start, nullptr) != 0) {
				_exit(1);
			}
		}
		if(leader_exits) {
			syscall(SYS_exit, 0);
		}
		for(;;) {
			pause();
		}
	}

	void wait_for_zombie_leader() const {
		const std::string stat = "/proc/" + std::to_string(m_child.pid) + "/stat";
		for(int i = 0; i < 5000; i++) {
			std::ifstream in(stat);
			std::string line;
			std::getline(in, line);
			const auto comm_end = line.rfind(')');
			if(comm_end != std::string::npos && comm_end + 2 < line.size() &&
			   line[comm_end + 2] == 'Z') {
				return;
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}
		throw std::runtime_error("the leader did not exit");
	}

	child_process m_child;
	std::vector<pid_t> m_tids;
	bool m_unshare_refused = false;
};

// Opens a nodriver inspector with a full scan. The scan rejects a process whose cgroup files it
// cannot read, and as non-root that is every process: then it returns false.
bool open_full_scan(sinsp& inspector) {
	inspector.open_nodriver(true);
	return inspector.m_thread_manager->find_thread(getpid(), true) != nullptr;
}

// Whether kcmp() can compare the files of `pid` with the files of each of `tids`. When it cannot
// (no syscall, or a seccomp profile or a missing capability refuses it), the scan assumes that
// the threads share the files of their process.
bool kcmp_compares_files(pid_t pid, const std::vector<pid_t>& tids) {
#ifdef SYS_kcmp
	constexpr int kcmp_files = 2;  // KCMP_FILES of enum kcmp_type in linux/kcmp.h
	for(const pid_t tid : tids) {
		if(syscall(SYS_kcmp, pid, tid, kcmp_files, 0, 0) < 0) {
			return false;
		}
	}
	return true;
#else
	return false;
#endif
}

}  // namespace

// The scan finds a process whose leader exited, with the fds that its threads still hold.
TEST(proc_scan, finds_a_process_whose_leader_exited) {
	scan_target target(2, true);
	ASSERT_EQ(target.tids().size(), 2);

	sinsp inspector;
	if(!open_full_scan(inspector)) {
		SCAP_GTEST_SKIP("the /proc scan cannot read this process (it needs root)");
	}

	auto leader = inspector.m_thread_manager->find_thread(target.pid(), true);
	ASSERT_NE(leader, nullptr);
	// The leader exited: it is dead, and only its threads are alive.
	EXPECT_TRUE(leader->is_dead());
	EXPECT_EQ(leader->m_tginfo->get_thread_count(), target.tids().size());
	// Read through a live thread: the zombie leader has no exe link.
	EXPECT_FALSE(leader->m_exepath.empty());
	const sinsp_fdinfo* fdinfo = leader->get_fdtable().find(s_process_fd);
	ASSERT_NE(fdinfo, nullptr);
	EXPECT_EQ(fdinfo->m_name, "/dev/null");

	for(const pid_t tid : target.tids()) {
		auto thread = inspector.m_thread_manager->find_thread(tid, true);
		ASSERT_NE(thread, nullptr) << "tid " << tid;
		EXPECT_EQ(thread->get_fd_table(), leader->get_fd_table()) << "tid " << tid;
	}
}

// Skips the test if the threads of `target` cannot have fds of their own, or if kcmp() cannot tell.
#define SKIP_IF_THREADS_CANNOT_UNSHARE_FILES(target)                           \
	do {                                                                       \
		if((target).unshare_refused()) {                                       \
			SCAP_GTEST_SKIP("unshare(CLONE_FILES) is refused here");           \
		}                                                                      \
		ASSERT_EQ((target).tids().size(), 2);                                  \
		if(!kcmp_compares_files((target).pid(), (target).tids())) {            \
			SCAP_GTEST_SKIP("kcmp() cannot compare the files of the threads"); \
		}                                                                      \
	} while(0)

// A thread that unshared its files keeps its own fd table, read from its own fd directory. The
// other threads share the table of the process.
TEST(proc_scan, a_thread_that_unshared_its_files_has_its_own_fd_table) {
	scan_target target(2, false, 1);
	SKIP_IF_THREADS_CANNOT_UNSHARE_FILES(target);

	sinsp inspector;
	if(!open_full_scan(inspector)) {
		SCAP_GTEST_SKIP("the /proc scan cannot read this process (it needs root)");
	}

	auto leader = inspector.m_thread_manager->find_thread(target.pid(), true);
	ASSERT_NE(leader, nullptr);
	ASSERT_NE(leader->get_fdtable().find(s_process_fd), nullptr);
	EXPECT_EQ(leader->get_fdtable().find(s_thread_fd), nullptr);

	// The report order of the threads is not known: one has its own table, one shares.
	int own_tables = 0;
	for(const pid_t tid : target.tids()) {
		auto thread = inspector.m_thread_manager->find_thread(tid, true);
		ASSERT_NE(thread, nullptr) << "tid " << tid;
		if(thread->get_fd_table() == leader->get_fd_table()) {
			EXPECT_TRUE(thread->m_flags & PPM_CL_CLONE_FILES) << "tid " << tid;
			continue;
		}
		own_tables++;
		EXPECT_FALSE(thread->m_flags & PPM_CL_CLONE_FILES) << "tid " << tid;
		const sinsp_fdinfo* fdinfo = thread->get_fdtable().find(s_thread_fd);
		ASSERT_NE(fdinfo, nullptr) << "tid " << tid;
		EXPECT_EQ(fdinfo->m_name, "/dev/zero");
		// The fds before the unshare are in the copy too.
		EXPECT_NE(thread->get_fdtable().find(s_process_fd), nullptr) << "tid " << tid;
	}
	EXPECT_EQ(own_tables, 1);
}

// A thread with its own fd table looks up a single fd (for example, one that it received with
// SCM_RIGHTS) in its own fd directory, and the fd goes to its own table.
TEST(proc_scan, a_thread_with_its_own_fd_table_looks_up_its_own_fd) {
	scan_target target(2, false, 1);
	SKIP_IF_THREADS_CANNOT_UNSHARE_FILES(target);

	sinsp inspector;
	if(!open_full_scan(inspector)) {
		SCAP_GTEST_SKIP("the /proc scan cannot read this process (it needs root)");
	}

	auto leader = inspector.m_thread_manager->find_thread(target.pid(), true);
	ASSERT_NE(leader, nullptr);
	std::shared_ptr<sinsp_threadinfo> thread;
	for(const pid_t tid : target.tids()) {
		auto candidate = inspector.m_thread_manager->find_thread(tid, true);
		ASSERT_NE(candidate, nullptr) << "tid " << tid;
		if(candidate->get_fd_table() != leader->get_fd_table()) {
			thread = candidate;
		}
	}
	ASSERT_NE(thread, nullptr);

	// Forget the fd that only the thread holds, then look it up as the parser does.
	thread->get_fdtable().erase(s_thread_fd);
	ASSERT_EQ(thread->get_fdtable().find(s_thread_fd), nullptr);
	scap_threadinfo scap_tinfo{};
	inspector.m_thread_manager->thread_to_scap(*thread, &scap_tinfo);
	char error[SCAP_LASTERR_SIZE] = {};
	ASSERT_EQ(scap_get_fdinfo(inspector.get_scap_platform(), &scap_tinfo, s_thread_fd, error),
	          SCAP_SUCCESS)
	        << error;

	const sinsp_fdinfo* fdinfo = thread->get_fdtable().find(s_thread_fd);
	ASSERT_NE(fdinfo, nullptr);
	EXPECT_EQ(fdinfo->m_name, "/dev/zero");
	EXPECT_EQ(leader->get_fdtable().find(s_thread_fd), nullptr);
}

// A nodriver refresh keeps the entry of a known thread. A thread that started since the last
// scan shares the table of its process, which the kept entry of the main thread holds.
TEST(proc_scan, a_thread_that_started_since_the_last_scan_shares_the_table_of_its_process) {
	const int fd = open("/dev/null", O_RDONLY);
	ASSERT_GE(fd, 0);
	ASSERT_EQ(dup2(fd, s_process_fd), s_process_fd);
	close(fd);

	sinsp inspector;
	if(!open_full_scan(inspector)) {
		close(s_process_fd);
		SCAP_GTEST_SKIP("the /proc scan cannot read this process (it needs root)");
	}
	auto leader = inspector.m_thread_manager->find_thread(getpid(), true);
	ASSERT_NE(leader, nullptr);
	ASSERT_NE(leader->get_fdtable().find(s_process_fd), nullptr);

	std::atomic<pid_t> tid{0};
	std::atomic<bool> done{false};
	std::thread thread([&] {
		tid = static_cast<pid_t>(syscall(SYS_gettid));
		while(!done) {
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}
	});
	while(tid == 0) {
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}

	inspector.refresh_proc_list();
	auto worker = inspector.m_thread_manager->find_thread(tid, true);
	done = true;
	thread.join();
	close(s_process_fd);

	EXPECT_EQ(inspector.m_thread_manager->find_thread(getpid(), true), leader);
	ASSERT_NE(worker, nullptr);
	EXPECT_EQ(worker->get_fd_table(), leader->get_fd_table());
	EXPECT_NE(worker->get_fdtable().find(s_process_fd), nullptr);
}

namespace {

// A process with one thread besides the leader. The thread unshares its files when
// unshare_files() tells it to. Then it opens /dev/zero on the fd number that is /dev/null in the
// table of the process.
class late_unsharing_target {
public:
	late_unsharing_target() {
		int report[2];
		int command[2];
		if(pipe(report) != 0) {
			throw std::runtime_error("pipe failed");
		}
		if(pipe(command) != 0) {
			close(report[0]);
			close(report[1]);
			throw std::runtime_error("pipe failed");
		}
		m_child.pid = fork();
		if(m_child.pid < 0) {
			for(const int fd : {report[0], report[1], command[0], command[1]}) {
				close(fd);
			}
			throw std::runtime_error("fork failed");
		}
		if(m_child.pid == 0) {
			close(report[0]);
			close(command[1]);
			run(report[1], command[0]);
		}
		close(report[1]);
		close(command[0]);
		m_report_fd = report[0];
		m_command_fd = command[1];
		if(read(m_report_fd, &m_tid, sizeof(m_tid)) != sizeof(m_tid)) {
			throw std::runtime_error("the thread did not start");
		}
	}

	~late_unsharing_target() {
		close(m_report_fd);
		close(m_command_fd);
	}

	late_unsharing_target(const late_unsharing_target&) = delete;
	late_unsharing_target& operator=(const late_unsharing_target&) = delete;

	pid_t pid() const { return m_child.pid; }
	pid_t tid() const { return m_tid; }

	// Returns false if unshare(CLONE_FILES) is refused in the thread.
	bool unshare_files() {
		const char go = 0;
		pid_t reply;
		if(write(m_command_fd, &go, 1) != 1 ||
		   read(m_report_fd, &reply, sizeof(reply)) != sizeof(reply)) {
			throw std::runtime_error("the thread did not answer");
		}
		return reply != s_unshare_refused;
	}

private:
	static int s_command_fd;

	[[noreturn]] static void run(int report_fd, int command_fd) {
		const int fd = open("/dev/null", O_RDONLY);
		if(fd < 0 || dup2(fd, s_process_fd) < 0) {
			_exit(1);
		}
		s_report_fd = report_fd;
		s_command_fd = command_fd;
		pthread_t thread;
		if(pthread_create(&thread, nullptr, wait_unshare_open, nullptr) != 0) {
			_exit(1);
		}
		for(;;) {
			pause();
		}
	}

	static void* wait_unshare_open(void*) {
		const auto tid = static_cast<pid_t>(syscall(SYS_gettid));
		if(write(s_report_fd, &tid, sizeof(tid)) != sizeof(tid)) {
			_exit(1);
		}
		char go;
		if(read(s_command_fd, &go, 1) != 1) {
			_exit(1);
		}
		if(unshare(CLONE_FILES) != 0) {
			report_and_wait(s_unshare_refused);
		}
		const int zero = open("/dev/zero", O_RDONLY);
		if(zero < 0 || dup2(zero, s_process_fd) < 0) {
			_exit(1);
		}
		report_and_wait(tid);
	}

	child_process m_child;
	pid_t m_tid = 0;
	int m_report_fd = -1;
	int m_command_fd = -1;
};

int late_unsharing_target::s_command_fd = -1;

// A nodriver refresh after the thread of `target` unshares its files. If `full_table`, the
// thread table has no room for a new entry during the refresh. The refresh keeps the entry of
// the thread, with its plugin fields and its place in its group. The thread takes a new table,
// and its fds do not go to the table of its process.
void refresh_after_late_unshare(late_unsharing_target& target, bool full_table) {
	sinsp inspector;
	if(!open_full_scan(inspector)) {
		SCAP_GTEST_SKIP("the /proc scan cannot read this process (it needs root)");
	}
	if(!kcmp_compares_files(target.pid(), {target.tid()})) {
		SCAP_GTEST_SKIP("kcmp() cannot compare the files of the threads");
	}
	auto leader = inspector.m_thread_manager->find_thread(target.pid(), true);
	ASSERT_NE(leader, nullptr);
	auto worker = inspector.m_thread_manager->find_thread(target.tid(), true);
	ASSERT_NE(worker, nullptr);
	ASSERT_EQ(worker->get_fd_table(), leader->get_fd_table());
	ASSERT_NE(leader->m_tginfo, nullptr);
	const auto thread_count = leader->m_tginfo->get_thread_count();
	auto field = inspector.m_thread_manager->dynamic_fields()
	                     ->add_field("test_field", SS_PLUGIN_ST_UINT64)
	                     .into<uint64_t>();
	worker->write_field(field, uint64_t{42});

	if(!target.unshare_files()) {
		SCAP_GTEST_SKIP("unshare(CLONE_FILES) is refused here");
	}
	if(full_table) {
		inspector.m_thread_manager->set_max_thread_table_size(
		        inspector.m_thread_manager->get_thread_count());
	}
	inspector.refresh_proc_list();

	EXPECT_EQ(inspector.m_thread_manager->find_thread(target.pid(), true), leader);
	EXPECT_EQ(inspector.m_thread_manager->find_thread(target.tid(), true), worker);
	EXPECT_EQ(leader->m_tginfo->get_thread_count(), thread_count);
	uint64_t value = 0;
	worker->read_field(field, value);
	EXPECT_EQ(value, 42);

	const sinsp_fdinfo* fdinfo = leader->get_fdtable().find(s_process_fd);
	ASSERT_NE(fdinfo, nullptr);
	EXPECT_EQ(fdinfo->m_name, "/dev/null");
	EXPECT_FALSE(worker->m_flags & PPM_CL_CLONE_FILES);
	EXPECT_NE(worker->get_fd_table(), leader->get_fd_table());
	fdinfo = worker->get_fdtable().find(s_process_fd);
	ASSERT_NE(fdinfo, nullptr);
	EXPECT_EQ(fdinfo->m_name, "/dev/zero");
}

}  // namespace

TEST(proc_scan, a_thread_that_unshared_its_files_since_the_last_scan_gets_its_own_table) {
	late_unsharing_target target;
	refresh_after_late_unshare(target, false);
}

TEST(proc_scan, a_thread_that_unshared_its_files_gets_its_own_table_in_a_full_thread_table) {
	late_unsharing_target target;
	refresh_after_late_unshare(target, true);
}

#endif
