#include <libscap/scap.h>
#include <libscap/scap_engines.h>
#include <libscap/scap_engine_util.h>
#include <gtest/gtest.h>
#include <unordered_set>
#include <syscall.h>
#include <dirent.h>
#include <sched.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <helpers/engines.h>
#include <libpman.h>
#include <libscap/linux/scap_linux_platform.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>

static falcosecurity_log_severity severity_level = FALCOSECURITY_LOG_SEV_WARNING;

static void test_open_log_fn(const char* component,
                             const char* msg,
                             falcosecurity_log_severity sev) {
	if(sev <= severity_level) {
		if(component != NULL) {
			printf("%s: %s", component, msg);
		} else {
			// libbpf logs have no components
			printf("%s", msg);
		}
	}
}

scap_t* open_modern_bpf_engine(char* error_buf,
                               int32_t* rc,
                               unsigned long buffer_dim,
                               uint16_t cpus_for_each_buffer,
                               bool online_only,
                               std::unordered_set<uint32_t> ppm_sc_set = {}) {
	struct scap_open_args oargs {};

	/* If empty we fill with all syscalls */
	if(ppm_sc_set.empty()) {
		for(int i = 0; i < PPM_SC_MAX; i++) {
			oargs.ppm_sc_of_interest.ppm_sc[i] = 1;
		}
	} else {
		for(auto ppm_sc : ppm_sc_set) {
			oargs.ppm_sc_of_interest.ppm_sc[ppm_sc] = 1;
		}
	}

	struct scap_modern_bpf_engine_params modern_bpf_params = {
	        .cpus_for_each_buffer = cpus_for_each_buffer,
	        .allocate_online_only = online_only,
	        .buffer_bytes_dim = buffer_dim,
	        .disable_iterators = false,
	};
	oargs.engine_params = &modern_bpf_params;
	oargs.log_fn = test_open_log_fn;

	return scap_open(&oargs, &scap_modern_bpf_engine, error_buf, rc);
}

TEST(modern_bpf, open_engine) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* we want 1 ring buffer for each CPU */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, 1, true);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS)
	        << "unable to open modern bpf engine: " << error_buffer << std::endl;
	scap_close(h);
}

static int count_open_fds() {
	DIR* dir = opendir("/proc/self/fd");
	if(!dir) {
		return -1;
	}
	int n = 0;
	while(readdir(dir)) {
		n++;
	}
	closedir(dir);
	return n;
}

/* The syscall tracepoint check of libpman moves a thread of its own from CPU to CPU, and on kernels
 * that need them, libpman raises the soft RLIMIT_NOFILE for the perf events of the TOCTOU
 * mitigation programs. Opening and closing the engine twice must leave the CPU affinity, the file
 * descriptor limits and the file descriptors of this process as they were.
 */
TEST(modern_bpf, open_close_keeps_process_state) {
	cpu_set_t cpus_before;
	ASSERT_EQ(sched_getaffinity(0, sizeof(cpus_before), &cpus_before), 0);
	struct rlimit limit_before {};
	ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &limit_before), 0);
	const int fds_before = count_open_fds();
	ASSERT_GT(fds_before, 0);

	for(int i = 0; i < 2; i++) {
		char error_buffer[FILENAME_MAX]{};
		int ret = 0;
		scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, 1, true);
		ASSERT_FALSE(!h || ret != SCAP_SUCCESS)
		        << "unable to open modern bpf engine: " << error_buffer << std::endl;
		scap_close(h);

		cpu_set_t cpus_after;
		ASSERT_EQ(sched_getaffinity(0, sizeof(cpus_after), &cpus_after), 0);
		ASSERT_TRUE(CPU_EQUAL(&cpus_before, &cpus_after)) << "open/close cycle " << i;
		struct rlimit limit_after {};
		ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &limit_after), 0);
		ASSERT_EQ(limit_after.rlim_cur, limit_before.rlim_cur) << "open/close cycle " << i;
		ASSERT_EQ(limit_after.rlim_max, limit_before.rlim_max) << "open/close cycle " << i;
		ASSERT_EQ(count_open_fds(), fds_before) << "open/close cycle " << i;
	}
}

TEST(modern_bpf, empty_buffer_dim) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 0, 1, true);
	ASSERT_TRUE(!h || ret != SCAP_SUCCESS)
	        << "the buffer dimension is 0, we should fail: " << error_buffer << std::endl;
	/* In case of failure the `scap_close(h)` is already called in the vtable `init` method */
}

/* An open that fails before libpman configures its state must not close a file descriptor that
 * libpman did not open. The "threadsafe" death test style runs the test in a new process, so the
 * open is the first one there, whatever ran before it in this one.
 */
TEST(modern_bpf, failed_open_closes_no_fd_of_the_process) {
	::testing::FLAGS_gtest_death_test_style = "threadsafe";
	EXPECT_EXIT(
	        {
		        // fd 0 is open, so that a close of it shows.
		        if(fcntl(STDIN_FILENO, F_GETFD) == -1 && open("/dev/null", O_RDONLY) != 0) {
			        _exit(2);
		        }
		        char error_buffer[FILENAME_MAX]{};
		        int ret = 0;
		        scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 0, 1, true);
		        _exit(h == nullptr && fcntl(STDIN_FILENO, F_GETFD) != -1 ? 0 : 1);
	        },
	        ::testing::ExitedWithCode(0),
	        "");
}

TEST(modern_bpf, wrong_buffer_dim) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* ring buffer dim is not a multiple of PAGE_SIZE */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 + 4 * 4096, 1, true);
	ASSERT_TRUE(!h || ret != SCAP_SUCCESS)
	        << "the buffer dimension is not a multiple of the page size, we should fail: "
	        << error_buffer << std::endl;
}

TEST(modern_bpf, not_enough_possible_CPUs) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;

	ssize_t num_possible_CPUs = num_possible_cpus();
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, num_possible_CPUs + 1, false);
	ASSERT_TRUE(!h || ret != SCAP_SUCCESS) << "the CPUs required for each ring buffer are greater "
	                                          "than the system possible CPUs, we should fail: "
	                                       << error_buffer << std::endl;
}

TEST(modern_bpf, not_enough_online_CPUs) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;

	ssize_t num_online_CPUs = sysconf(_SC_NPROCESSORS_ONLN);

	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, num_online_CPUs + 1, true);
	ASSERT_TRUE(!h || ret != SCAP_SUCCESS) << "the CPUs required for each ring buffer are greater "
	                                          "than the system online CPUs, we should fail: "
	                                       << error_buffer << std::endl;
}

TEST(modern_bpf, one_buffer_per_possible_CPU) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, 1, false);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS)
	        << "unable to open modern bpf engine with one ring buffer per CPU: " << error_buffer
	        << std::endl;

	ssize_t num_possible_CPUs = num_possible_cpus();
	uint32_t num_expected_rings = scap_get_ndevs(h);
	ASSERT_EQ(num_expected_rings, num_possible_CPUs)
	        << "we should have a ring buffer for every possible CPU!" << std::endl;

	check_event_is_not_overwritten(h);
	scap_close(h);
}

TEST(modern_bpf, one_buffer_every_two_possible_CPUs) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, 2, false);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS)
	        << "unable to open modern bpf engine with one ring buffer every 2 CPUs: "
	        << error_buffer << std::endl;

	ssize_t num_possible_CPUs = num_possible_cpus();
	uint32_t num_expected_rings = num_possible_CPUs / 2;
	if(num_possible_CPUs % 2 != 0) {
		num_expected_rings++;
	}
	uint32_t num_rings = scap_get_ndevs(h);
	ASSERT_EQ(num_rings, num_expected_rings)
	        << "we should have one ring buffer every 2 CPUs!" << std::endl;

	check_event_is_not_overwritten(h);
	scap_close(h);
}

TEST(modern_bpf, one_buffer_shared_between_all_possible_CPUs_with_special_value) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* `0` is a special value that means one single shared ring buffer */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, 0, false);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	uint32_t num_rings = scap_get_ndevs(h);
	ASSERT_EQ(num_rings, 1) << "we should have only one ring buffer shared between all CPUs!"
	                        << std::endl;

	check_event_is_not_overwritten(h);
	scap_close(h);
}

/* In this test we don't need to check for buffer corruption with `check_event_is_not_overwritten`
 * we have already done it in the previous test
 * `one_buffer_shared_between_all_CPUs_with_special_value`.
 */
TEST(modern_bpf, one_buffer_shared_between_all_online_CPUs_with_explicit_CPUs_number) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;

	ssize_t num_possible_CPUs = sysconf(_SC_NPROCESSORS_ONLN);

	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, num_possible_CPUs, true);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	uint32_t num_rings = scap_get_ndevs(h);
	ASSERT_EQ(num_rings, 1) << "we should have only one ring buffer shared between all CPUs!"
	                        << std::endl;

	scap_close(h);
}

TEST(modern_bpf, read_in_order_one_buffer_per_online_CPU) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* We use buffers of 1 MB to be sure that we don't have drops */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 1, true);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS)
	        << "unable to open modern bpf engine with one ring buffer per CPU: " << error_buffer
	        << std::endl;

	check_event_order(h);
	scap_close(h);
}

TEST(modern_bpf, read_in_order_one_buffer_every_two_online_CPUs) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* We use buffers of 1 MB to be sure that we don't have drops */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 2, true);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS)
	        << "unable to open modern bpf engine with one ring buffer every 2 CPUs: "
	        << error_buffer << std::endl;

	check_event_order(h);
	scap_close(h);
}

TEST(modern_bpf, read_in_order_one_buffer_shared_between_all_possible_CPUs) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* We use buffers of 1 MB to be sure that we don't have drops */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 0, false);
	ASSERT_EQ(!h || ret != SCAP_SUCCESS, false)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	check_event_order(h);
	scap_close(h);
}

TEST(modern_bpf, scap_stats_check) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* We use buffers of 1 MB to be sure that we don't have drops */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 0, false);
	ASSERT_EQ(!h || ret != SCAP_SUCCESS, false)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	scap_stats stats;

	ASSERT_EQ(scap_start_capture(h), SCAP_SUCCESS);
	ASSERT_EQ(scap_get_stats(h, &stats), SCAP_SUCCESS);
	ASSERT_GT(stats.n_evts, 0);
	ASSERT_EQ(scap_stop_capture(h), SCAP_SUCCESS);
	scap_close(h);
}

TEST(modern_bpf, double_scap_stats_call) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* We use buffers of 1 MB to be sure that we don't have drops */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 0, false);
	ASSERT_EQ(!h || ret != SCAP_SUCCESS, false)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	scap_stats stats;
	ASSERT_EQ(scap_start_capture(h), SCAP_SUCCESS);

	ASSERT_EQ(scap_get_stats(h, &stats), SCAP_SUCCESS);
	ASSERT_GT(stats.n_evts, 0);

	/* Double call */
	ASSERT_EQ(scap_get_stats(h, &stats), SCAP_SUCCESS);
	ASSERT_GT(stats.n_evts, 0);

	ASSERT_EQ(scap_stop_capture(h), SCAP_SUCCESS);
	scap_close(h);
}

TEST(modern_bpf, metrics_v2_check_per_CPU_stats) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 0, false);
	ASSERT_EQ(!h || ret != SCAP_SUCCESS, false)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	ssize_t num_possible_CPUs = num_possible_cpus();

	// Enabling `METRICS_V2_KERNEL_COUNTERS_PER_CPU` we also enable `METRICS_V2_KERNEL_COUNTERS`
	uint32_t flags = METRICS_V2_KERNEL_COUNTERS_PER_CPU;
	uint32_t nstats = 0;
	int32_t rc = 0;
	const metrics_v2* stats_v2 = scap_get_stats_v2(h, flags, &nstats, &rc);
	ASSERT_EQ(rc, SCAP_SUCCESS);
	ASSERT_TRUE(stats_v2);
	ASSERT_GT(nstats, 0);

	uint32_t i = 0;
	ssize_t found = 0;
	char expected_name[METRIC_NAME_MAX] = "";
	snprintf(expected_name, METRIC_NAME_MAX, N_EVENTS_PER_CPU_PREFIX "%ld", found);
	bool check_general_kernel_counters_presence = false;

	while(i < nstats) {
		// We check if `METRICS_V2_KERNEL_COUNTERS` are enabled as well
		if(strncmp(stats_v2[i].name, N_EVENTS_PREFIX, sizeof(N_EVENTS_PREFIX)) == 0) {
			check_general_kernel_counters_presence = true;
			i++;
			continue;
		}

		// `sizeof(N_EVENTS_PER_CPU_PREFIX)-1` because we need to exclude the `\0`
		if(strncmp(stats_v2[i].name,
		           N_EVENTS_PER_CPU_PREFIX,
		           sizeof(N_EVENTS_PER_CPU_PREFIX) - 1) == 0) {
			i++;
			// The next metric should be the number of drops
			snprintf(expected_name, METRIC_NAME_MAX, N_DROPS_PER_CPU_PREFIX "%ld", found);
			if(strncmp(stats_v2[i].name,
			           N_DROPS_PER_CPU_PREFIX,
			           sizeof(N_DROPS_PER_CPU_PREFIX) - 1) == 0) {
				i++;
				found++;
			} else {
				FAIL() << "Missing CPU drops for CPU " << found;
			}
		} else {
			i++;
		}
	}

	ASSERT_TRUE(check_general_kernel_counters_presence)
	        << "per-CPU counter are enabled but general kernel counters are not";

	// This test could fail in case of rare race conditions in which the number of available CPUs
	// changes between the scap_open and the `num_possible_cpus` function. In CI we shouldn't have
	// hot plugs so probably we can live with this.
	ASSERT_EQ(num_possible_CPUs, found) << "We didn't find the stats for all the CPUs";
	scap_close(h);
}

TEST(modern_bpf, metrics_v2_check_kernel_iter_stats) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* We use buffers of 1 MB to be sure that we don't have drops */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 0, false);
	ASSERT_EQ(!h || ret != SCAP_SUCCESS, false)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	constexpr uint32_t flags = METRICS_V2_KERNEL_ITER_COUNTERS;
	uint32_t nstats;
	int32_t rc;
	const metrics_v2* stats_v2 = scap_get_stats_v2(h, flags, &nstats, &rc);
	ASSERT_EQ(rc, SCAP_SUCCESS);
	ASSERT_GT(nstats, 0);

	// The entire set of stats we expect to find.
	const std::unordered_set<std::string> expected_stats_name = {
	        "n_evts_task",
	        "n_evts_task_file_pipe",
	        "n_evts_task_file_memfd",
	        "n_evts_task_file_regular",
	        "n_evts_task_file_directory",
	        "n_evts_task_file_socket_inet",
	        "n_evts_task_file_socket_inet6",
	        "n_evts_task_file_socket_unix",
	        "n_evts_task_file_socket_netlink",
	        "n_evts_task_file_anon_inode",
	        "n_drops_max_event_size",
	        "n_drops_task",
	        "n_drops_task_file_pipe",
	        "n_drops_task_file_memfd",
	        "n_drops_task_file_regular",
	        "n_drops_task_file_directory",
	        "n_drops_task_file_socket_inet",
	        "n_drops_task_file_socket_inet6",
	        "n_drops_task_file_socket_unix",
	        "n_drops_task_file_socket_netlink",
	        "n_drops_task_file_anon_inode",
	};

	for(uint32_t i = 0; i < nstats; i++) {
		const struct metrics_v2* stat = &stats_v2[i];

		// Check that we there's no unexpected stat.
		if(std::string stat_name{stat->name};
		   expected_stats_name.find(stat_name) == expected_stats_name.end()) {
			FAIL() << "unable to find stat '" << stat_name << "' into the array";
		}

		// All kernel iterator statistics are currently u64 monotonic counters.
		ASSERT_EQ(stat->type, METRIC_VALUE_TYPE_U64);
		ASSERT_EQ(stat->flags, METRICS_V2_KERNEL_ITER_COUNTERS);
		ASSERT_EQ(stat->unit, METRIC_VALUE_UNIT_COUNT);
		ASSERT_EQ(stat->metric_type, METRIC_VALUE_METRIC_TYPE_MONOTONIC);
	}

	scap_close(h);
}

TEST(modern_bpf, metrics_v2_check_results) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* We use buffers of 1 MB to be sure that we don't have drops */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 0, false);
	ASSERT_EQ(!h || ret != SCAP_SUCCESS, false)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	uint32_t flags = METRICS_V2_KERNEL_COUNTERS | METRICS_V2_LIBBPF_STATS;
	uint32_t nstats;
	int32_t rc;
	const metrics_v2* stats_v2 = scap_get_stats_v2(h, flags, &nstats, &rc);
	ASSERT_EQ(rc, SCAP_SUCCESS);
	ASSERT_GT(nstats, 0);

	/* These names should always be available */
	std::unordered_set<std::string> minimal_stats_name = {"n_evts"};
	if(scap_get_bpf_stats_enabled()) {
		minimal_stats_name.insert({"sys_enter.run_cnt",
		                           "sys_enter.run_time_ns",
		                           "sys_exit.run_cnt",
		                           "sys_exit.run_time_ns",
		                           "signal_deliver.run_cnt",
		                           "signal_deliver.run_time_ns"});
	}

	uint32_t i = 0;
	for(const auto& stat_name : minimal_stats_name) {
		for(i = 0; i < nstats; i++) {
			if(stat_name.compare(stats_v2[i].name) == 0) {
				break;
			}
		}

		if(i == nstats) {
			FAIL() << "unable to find stat '" << stat_name << "' into the array";
		}
	}

	// Check per-CPU stats are not enabled since we didn't provide the flag.
	for(i = 0; i < nstats; i++) {
		if(strncmp(stats_v2[i].name,
		           N_EVENTS_PER_CPU_PREFIX,
		           sizeof(N_EVENTS_PER_CPU_PREFIX) - 1) == 0) {
			FAIL() << "per-CPU counters are enabled but we didn't provide the flag!";
		}
	}

	scap_close(h);
}

TEST(modern_bpf, metrics_v2_check_empty) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* We use buffers of 1 MB to be sure that we don't have drops */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 0, false);
	ASSERT_EQ(!h || ret != SCAP_SUCCESS, false)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	uint32_t flags = 0;
	uint32_t nstats;
	int32_t rc;
	ASSERT_TRUE(scap_get_stats_v2(h, flags, &nstats, &rc));
	ASSERT_EQ(nstats, 0);
	ASSERT_EQ(rc, SCAP_SUCCESS);
	scap_close(h);
}

TEST(modern_bpf, double_metrics_v2_call) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	/* We use buffers of 1 MB to be sure that we don't have drops */
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 1 * 1024 * 1024, 0, false);
	ASSERT_EQ(!h || ret != SCAP_SUCCESS, false)
	        << "unable to open modern bpf engine with one single shared ring buffer: "
	        << error_buffer << std::endl;

	uint32_t flags = METRICS_V2_KERNEL_COUNTERS | METRICS_V2_LIBBPF_STATS;
	uint32_t nstats;
	int32_t rc;

	scap_get_stats_v2(h, flags, &nstats, &rc);
	ASSERT_EQ(rc, SCAP_SUCCESS);
	ASSERT_GT(nstats, 0);

	/* Double call */
	scap_get_stats_v2(h, flags, &nstats, &rc);
	ASSERT_EQ(rc, SCAP_SUCCESS);
	ASSERT_GT(nstats, 0);

	scap_close(h);
}

/*=============================== ITERATORS: INET SOCKETS ===========================*/

namespace {
struct fetched_fd {
	int64_t pid = 0;
	int64_t fd = -1;
	bool found = false;
	scap_fdinfo fdinfo{};
};

int32_t store_fetched_fd(void* ctx,
                         char* error,
                         int64_t tid,
                         scap_threadinfo* tinfo,
                         scap_fdinfo* fdinfo,
                         scap_threadinfo** new_tinfo) {
	auto* out = static_cast<fetched_fd*>(ctx);
	if(fdinfo != nullptr && tid == out->pid && fdinfo->fd == out->fd) {
		out->found = true;
		out->fdinfo = *fdinfo;
	}
	return SCAP_SUCCESS;
}

// Fetch `fd` of the current process through the `dump_task_file` BPF iterator, as the initial
// proc scan does.
int32_t fetch_fd_with_iterator(const int fd, fetched_fd& out, char* error) {
	out.pid = getpid();
	out.fd = fd;
	scap_fetch_callbacks callbacks{store_fetched_fd, &out};
	return pman_iter_fetch_procs_files(&callbacks, error);
}
}  // namespace

// A socket neither bound nor connected has no peer and no local port: it must not be reported as
// a server socket listening on port 0 (e.g. a UDP socket only used as an `ioctl()` handle).
TEST(modern_bpf, iterator_unbound_ipv4_socket_is_not_a_server) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, 1, true);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS) << "unable to open modern bpf engine: " << error_buffer;

	const int fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);
	fetched_fd out;
	char err[SCAP_LASTERR_SIZE]{};
	const int32_t res = fetch_fd_with_iterator(fd, out, err);
	close(fd);
	scap_close(h);

	if(res == SCAP_NOT_SUPPORTED) {
		GTEST_SKIP() << "dumping files with BPF iterators is not supported";
	}
	ASSERT_EQ(res, SCAP_SUCCESS) << err;
	ASSERT_TRUE(out.found) << "fd " << fd << " not fetched";
	EXPECT_EQ(out.fdinfo.type, SCAP_FD_IPV4_SOCK);
	EXPECT_EQ(out.fdinfo.info.ipv4info.sport, 0);
	EXPECT_EQ(out.fdinfo.info.ipv4info.dport, 0);
	EXPECT_EQ(out.fdinfo.info.ipv4info.l4proto, SCAP_L4_UDP);
}

TEST(modern_bpf, iterator_unbound_ipv6_socket_is_not_a_server) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, 1, true);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS) << "unable to open modern bpf engine: " << error_buffer;

	const int fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if(fd < 0) {
		scap_close(h);
		GTEST_SKIP() << "IPv6 not available";
	}
	fetched_fd out;
	char err[SCAP_LASTERR_SIZE]{};
	const int32_t res = fetch_fd_with_iterator(fd, out, err);
	close(fd);
	scap_close(h);

	if(res == SCAP_NOT_SUPPORTED) {
		GTEST_SKIP() << "dumping files with BPF iterators is not supported";
	}
	ASSERT_EQ(res, SCAP_SUCCESS) << err;
	ASSERT_TRUE(out.found) << "fd " << fd << " not fetched";
	EXPECT_EQ(out.fdinfo.type, SCAP_FD_IPV6_SOCK);
	EXPECT_EQ(out.fdinfo.info.ipv6info.sport, 0);
	EXPECT_EQ(out.fdinfo.info.ipv6info.dport, 0);
	EXPECT_EQ(out.fdinfo.info.ipv6info.l4proto, SCAP_L4_UDP);
}

// A listening socket must still be reported as a server socket with its local port.
TEST(modern_bpf, iterator_listening_ipv4_socket_is_a_server) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, 1, true);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS) << "unable to open modern bpf engine: " << error_buffer;

	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	ASSERT_GE(fd, 0);
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	ASSERT_EQ(bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
	ASSERT_EQ(listen(fd, 1), 0);
	socklen_t len = sizeof(addr);
	ASSERT_EQ(getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len), 0);

	fetched_fd out;
	char err[SCAP_LASTERR_SIZE]{};
	const int32_t res = fetch_fd_with_iterator(fd, out, err);
	close(fd);
	scap_close(h);

	if(res == SCAP_NOT_SUPPORTED) {
		GTEST_SKIP() << "dumping files with BPF iterators is not supported";
	}
	ASSERT_EQ(res, SCAP_SUCCESS) << err;
	ASSERT_TRUE(out.found) << "fd " << fd << " not fetched";
	EXPECT_EQ(out.fdinfo.type, SCAP_FD_IPV4_SERVSOCK);
	EXPECT_EQ(out.fdinfo.info.ipv4serverinfo.port, ntohs(addr.sin_port));
	EXPECT_EQ(out.fdinfo.info.ipv4serverinfo.l4proto, SCAP_L4_TCP);
}

/*=============================== ITERATORS: FILES ===========================*/

// A file has the device number of its filesystem, for a regular file and for a device node.
TEST(modern_bpf, iterator_file_has_a_device_number) {
	char error_buffer[FILENAME_MAX]{};
	int ret = 0;
	scap_t* h = open_modern_bpf_engine(error_buffer, &ret, 4 * 4096, 1, true);
	ASSERT_FALSE(!h || ret != SCAP_SUCCESS) << "unable to open modern bpf engine: " << error_buffer;

	// On these filesystems, `st_dev` is the device number of the filesystem.
	for(const char* const path : {"/proc/self/status", "/dev/null"}) {
		SCOPED_TRACE(path);
		const int fd = open(path, O_RDONLY);
		struct stat sb {};
		const int stat_res = fd < 0 ? -1 : fstat(fd, &sb);
		fetched_fd out;
		char err[SCAP_LASTERR_SIZE]{};
		const int32_t res = fetch_fd_with_iterator(fd, out, err);
		close(fd);
		if(res == SCAP_NOT_SUPPORTED) {
			scap_close(h);
			GTEST_SKIP() << "dumping files with BPF iterators is not supported";
		}
		EXPECT_EQ(stat_res, 0);
		EXPECT_EQ(res, SCAP_SUCCESS) << err;
		EXPECT_TRUE(out.found) << "fd " << fd << " not fetched";
		EXPECT_EQ(out.fdinfo.type, SCAP_FD_FILE_V2);
		EXPECT_NE(out.fdinfo.info.regularinfo.dev, 0u);
		EXPECT_EQ(out.fdinfo.info.regularinfo.dev, static_cast<uint32_t>(sb.st_dev));
	}
	scap_close(h);
}
