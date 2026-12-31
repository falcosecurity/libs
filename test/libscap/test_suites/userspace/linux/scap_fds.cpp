#include <gtest/gtest.h>
#include <libscap/scap.h>
#include <libscap/linux/scap_linux_platform.h>

#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

extern "C" {
#include <libscap/linux/scap_linux_int.h>

int32_t test_time_wait_socket_at_buffer_end(void);
int32_t test_duplicate_socket_inodes(void);
}

TEST(scap_fds, buffer_overflow_test) {
	int32_t res = test_time_wait_socket_at_buffer_end();
	ASSERT_EQ(res, SCAP_SUCCESS)
	        << "Expected SCAP_SUCCESS when parsing TIME_WAIT socket at buffer end";
}

TEST(scap_fds, duplicate_socket_inodes) {
	ASSERT_EQ(test_duplicate_socket_inodes(), SCAP_SUCCESS)
	        << "Expected duplicate socket inodes to replace the existing table entry";
}

namespace {

int32_t store_fdinfo(void* context,
                     char* error,
                     int64_t tid,
                     scap_threadinfo* tinfo,
                     scap_fdinfo* fdinfo,
                     scap_threadinfo** new_tinfo) {
	if(fdinfo != nullptr) {
		*static_cast<scap_fdinfo*>(context) = *fdinfo;
	}
	return SCAP_SUCCESS;
}

// Read the open file `path` of this process from /proc.
scap_fdinfo scan_file(const std::string& path, scap_file_devs& devs) {
	scap_fdinfo out{};
	scap_linux_platform platform{};
	scap_proclist proclist{};
	proclist.m_callbacks.m_proc_entry_cb = store_fdinfo;
	proclist.m_callbacks.m_callback_context = &out;
	scap_threadinfo tinfo{};
	tinfo.tid = tinfo.pid = getpid();
	char procdir[] = "/proc/self/";
	char error[SCAP_LASTERR_SIZE]{};
	scap_ns_socket_list* sockets = nullptr;

	const int fd = open(path.c_str(), O_RDONLY);
	EXPECT_GE(fd, 0) << path << ": " << strerror(errno);
	EXPECT_EQ(scap_fd_get_fdinfo(&platform,
	                             &proclist,
	                             procdir,
	                             getpid(),
	                             &tinfo,
	                             fd,
	                             &sockets,
	                             &devs,
	                             error),
	          SCAP_SUCCESS)
	        << error;
	close(fd);
	return out;
}

uint32_t scan_dev(const std::string& path, scap_file_devs& devs) {
	const scap_fdinfo fdinfo = scan_file(path, devs);
	EXPECT_EQ(fdinfo.type, SCAP_FD_FILE_V2);
	return fdinfo.info.regularinfo.dev;
}

uint32_t st_dev_of(const std::string& path) {
	struct stat sb {};
	EXPECT_EQ(stat(path.c_str(), &sb), 0) << path << ": " << strerror(errno);
	return static_cast<uint32_t>(sb.st_dev);
}

// The exit code of a child process that cannot create the mounts for its test.
constexpr int k_cannot_mount = 77;

// Run `check` in a child process with a tmpfs on a new directory. The mounts go away with the mount
// namespace of the child.
void run_with_mounts(void (*check)(const std::string& root)) {
	char root[] = "/tmp/scap_fds_mounts_XXXXXX";
	ASSERT_NE(mkdtemp(root), nullptr) << strerror(errno);
	const pid_t pid = fork();
	if(pid == 0) {
		if(unshare(CLONE_NEWNS) != 0 ||
		   mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
		   mount("tmpfs", root, "tmpfs", 0, nullptr) != 0) {
			_exit(k_cannot_mount);
		}
		check(root);
		_exit(::testing::Test::HasFailure() ? 1 : 0);
	}
	int status = 0;
	const pid_t waited = pid < 0 ? -1 : waitpid(pid, &status, 0);
	EXPECT_EQ(rmdir(root), 0) << strerror(errno);
	ASSERT_EQ(waited, pid);
	ASSERT_TRUE(WIFEXITED(status));
	if(WEXITSTATUS(status) == k_cannot_mount) {
		GTEST_SKIP() << "cannot create the mounts";
	}
	EXPECT_EQ(WEXITSTATUS(status), 0);
}

// Scan a file of each layer of an overlayfs with two layers on different filesystems.
void check_overlayfs_devs(const std::string& root) {
	for(const char* const dir : {"/a", "/b", "/merged"}) {
		mkdir((root + dir).c_str(), 0700);
	}
	// With xino, the files can have the `st_dev` of the overlayfs.
	const std::string layers = "xino=off,lowerdir=" + root + "/a:" + root + "/b";
	const std::string merged = root + "/merged";
	if(mount("tmpfs", (root + "/b").c_str(), "tmpfs", 0, nullptr) != 0) {
		_exit(k_cannot_mount);
	}
	std::ofstream(root + "/a/in_a") << "a";
	std::ofstream(root + "/b/in_b") << "b";
	if(mount("overlay", merged.c_str(), "overlay", MS_RDONLY, layers.c_str()) != 0) {
		_exit(k_cannot_mount);
	}

	// A directory always has the device number of the overlayfs.
	const uint32_t dev = st_dev_of(merged);
	EXPECT_NE(st_dev_of(merged + "/in_a"), dev);
	EXPECT_NE(st_dev_of(merged + "/in_b"), dev);
	scap_file_devs devs{};
	EXPECT_EQ(scan_dev(merged + "/in_a", devs), dev);
	EXPECT_EQ(scan_dev(merged + "/in_b", devs), dev);
	EXPECT_GT(devs.mountinfo_ns, 0u);
	scap_fd_free_file_devs(&devs);

	// A scan that used all of its time for mountinfo files leaves the device number unknown.
	scap_file_devs late{};
	late.mountinfo_timeout_ms = 1000;
	late.mountinfo_ns = UINT64_MAX;
	EXPECT_EQ(scan_dev(merged + "/in_b", late), 0u);
	EXPECT_EQ(late.mountinfo_ns, UINT64_MAX);
	EXPECT_EQ(late.skipped_files, 1u);
	// Without a limit, the same scan reads the file.
	late.mountinfo_timeout_ms = SCAP_PROC_SCAN_MOUNTINFO_TIMEOUT_NONE;
	EXPECT_EQ(scan_dev(merged + "/in_b", late), dev);
	EXPECT_EQ(late.skipped_files, 1u);
	scap_fd_free_file_devs(&late);
}

// Mount a filesystem that has no block device, and that libscap does not know.
void mount_unknown_filesystem(const std::string& dir) {
	if(mkdir(dir.c_str(), 0700) != 0 ||
	   mount("binfmt_misc", dir.c_str(), "binfmt_misc", 0, nullptr) != 0) {
		_exit(k_cannot_mount);
	}
}

void check_unknown_filesystem_dev(const std::string& root) {
	const std::string a = root + "/a";
	const std::string b = root + "/b";
	mount_unknown_filesystem(a);
	mount_unknown_filesystem(b);
	scap_file_devs devs{};
	EXPECT_EQ(scan_dev(a + "/status", devs), st_dev_of(a));
	EXPECT_GT(devs.mountinfo_ns, 0u);

	// One read serves all the mounts in the file, also for another task.
	devs.mountinfo_ns = 0;
	devs.mountinfo_tid = 0;
	EXPECT_EQ(scan_dev(a + "/status", devs), st_dev_of(a));
	EXPECT_EQ(scan_dev(b + "/status", devs), st_dev_of(b));
	EXPECT_EQ(devs.mountinfo_ns, 0u);
	scap_fd_free_file_devs(&devs);
}

// Scan a file on a mount that the mountinfo file does not show.
void check_hidden_mount(const std::string& root) {
	const std::string dir = root + "/a";
	mount_unknown_filesystem(dir);
	const int dirfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY);
	ASSERT_GE(dirfd, 0) << strerror(errno);
	ASSERT_EQ(umount2(dir.c_str(), MNT_DETACH), 0) << strerror(errno);
	const std::string file = "/proc/self/fd/" + std::to_string(dirfd) + "/status";

	scap_file_devs devs{};
	EXPECT_EQ(scan_dev(file, devs), 0u);
	EXPECT_GT(devs.mountinfo_ns, 0u);

	// The scan does not read the file of the same task again.
	devs.mountinfo_ns = 0;
	EXPECT_EQ(scan_dev(file, devs), 0u);
	EXPECT_EQ(devs.mountinfo_ns, 0u);

	// Another task can have the mount in its file.
	devs.mountinfo_tid = 0;
	EXPECT_EQ(scan_dev(file, devs), 0u);
	EXPECT_GT(devs.mountinfo_ns, 0u);
	scap_fd_free_file_devs(&devs);
	close(dirfd);
}

}  // namespace

// On most filesystems, the device number of a file is its `st_dev`, and no mountinfo read is
// needed.
TEST(scap_fds, file_has_a_device_number) {
	scap_file_devs devs{};
	EXPECT_EQ(scan_dev("/proc/self/status", devs), st_dev_of("/proc/self/status"));
	EXPECT_EQ(scan_dev("/dev/null", devs), st_dev_of("/dev/null"));
	EXPECT_EQ(scan_dev("/proc/self/ns/net", devs), st_dev_of("/proc/self/ns/net"));
	EXPECT_EQ(devs.mountinfo_ns, 0u);
	scap_fd_free_file_devs(&devs);
}

// The scan does not leave files without a device number in silence.
TEST(scap_fds, warns_about_files_that_the_time_limit_skipped) {
	static std::string log;
	log.clear();
	scap_linux_platform platform{};
	platform.m_log_fn = [](const char*, const char* msg, falcosecurity_log_severity sev) {
		EXPECT_EQ(sev, FALCOSECURITY_LOG_SEV_WARNING);
		log += msg;
	};
	scap_file_devs devs{};
	scap_fd_warn_skipped_file_devs(&platform, &devs);
	EXPECT_EQ(log, "");

	devs.mountinfo_timeout_ms = 1234;
	devs.skipped_files = 56;
	scap_fd_warn_skipped_file_devs(&platform, &devs);
	EXPECT_NE(log.find("(1234 ms)"), std::string::npos) << log;
	EXPECT_NE(log.find("56 open files"), std::string::npos) << log;
	// The log buffer has room for the whole message.
	EXPECT_NE(log.find("(0 means no limit)"), std::string::npos) << log;
}

// The layers of an overlayfs can have an `st_dev` of their own. The drivers report the device
// number of the overlayfs itself, so the scan does too. Without root, run this under `unshare
// -Urm`.
TEST(scap_fds, overlayfs_file_has_the_device_number_of_the_mount) {
	run_with_mounts(check_overlayfs_devs);
}

// The scan does not trust the `st_dev` of a filesystem that it does not know.
TEST(scap_fds, unknown_filesystem_needs_mountinfo) {
	run_with_mounts(check_unknown_filesystem_dev);
}

TEST(scap_fds, one_mountinfo_read_per_task_for_a_hidden_mount) {
	run_with_mounts(check_hidden_mount);
}
