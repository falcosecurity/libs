#include "../../event_class/event_class.h"

#ifdef __NR_fchmodat2

#include <stdlib.h> /* Definitions for `mkstemp`. */

TEST(SyscallExit, fchmodat2X_success) {
	auto evt_test = get_syscall_event_test(__NR_fchmodat2, EXIT_EVENT);

	/* The regular file whose mode the syscall changes. */
	char pathname[] = "/tmp/fchmodat2_XXXXXX";
	int fd = mkstemp(pathname);
	assert_syscall_state(SYSCALL_SUCCESS, "mkstemp", fd, NOT_EQUAL, -1);
	close(fd);

	evt_test->enable_capture();

	/*=============================== TRIGGER SYSCALL  ===========================*/

	/* `AT_SYMLINK_NOFOLLOW` is the reason why `fchmodat2` exists: on a regular file the call
	 * succeeds, while on a symbolic link it fails with `EOPNOTSUPP`.
	 */
	int32_t dirfd = AT_FDCWD;
	uint32_t mode = S_IRUSR | S_IWUSR;
	uint32_t flags = AT_SYMLINK_NOFOLLOW;
	int64_t res = syscall(__NR_fchmodat2, dirfd, pathname, mode, flags);
	/* Save `errno`, so that `unlink` doesn't hide an `ENOSYS` from the check below. */
	int fchmodat2_errno = errno;
	unlink(pathname);
	errno = fchmodat2_errno;
	assert_syscall_state(SYSCALL_SUCCESS, "fchmodat2", res, NOT_EQUAL, -1);

	/*=============================== TRIGGER SYSCALL ===========================*/

	evt_test->disable_capture();

	evt_test->assert_event_presence();

	if(HasFatalFailure()) {
		return;
	}

	evt_test->parse_event();

	evt_test->assert_header();

	/*=============================== ASSERT PARAMETERS  ===========================*/

	/* Parameter 1: res (type: PT_ERRNO) */
	evt_test->assert_numeric_param(1, (int64_t)res);

	/* Parameter 2: dirfd (type: PT_FD) */
	evt_test->assert_numeric_param(2, (int64_t)PPM_AT_FDCWD);

	/* Parameter 3: filename (type: PT_FSRELPATH) */
	evt_test->assert_charbuf_param(3, pathname);

	/* Parameter 4: mode (type: PT_MODE) */
	evt_test->assert_numeric_param(4, (uint32_t)(PPM_S_IRUSR | PPM_S_IWUSR));

	/* Parameter 5: flags (type: PT_FLAGS32) */
	evt_test->assert_numeric_param(5, (uint32_t)PPM_AT_SYMLINK_NOFOLLOW);

	/*=============================== ASSERT PARAMETERS  ===========================*/

	evt_test->assert_num_params_pushed(5);
}

TEST(SyscallExit, fchmodat2X_failure) {
	auto evt_test = get_syscall_event_test(__NR_fchmodat2, EXIT_EVENT);

	evt_test->enable_capture();

	/*=============================== TRIGGER SYSCALL  ===========================*/

	int32_t mock_dirfd = -1;
	const char* pathname = "*//null";
	uint32_t mode = S_IXUSR;
	uint32_t flags = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;
	assert_syscall_state(SYSCALL_FAILURE,
	                     "fchmodat2",
	                     syscall(__NR_fchmodat2, mock_dirfd, pathname, mode, flags));
	int64_t errno_value = -errno;

	/*=============================== TRIGGER SYSCALL ===========================*/

	evt_test->disable_capture();

	evt_test->assert_event_presence();

	if(HasFatalFailure()) {
		return;
	}

	evt_test->parse_event();

	evt_test->assert_header();

	/*=============================== ASSERT PARAMETERS  ===========================*/

	/* Parameter 1: res (type: PT_ERRNO) */
	evt_test->assert_numeric_param(1, (int64_t)errno_value);

	/* Parameter 2: dirfd (type: PT_FD) */
	evt_test->assert_numeric_param(2, (int64_t)mock_dirfd);

	/* Parameter 3: filename (type: PT_FSRELPATH) */
	evt_test->assert_charbuf_param(3, pathname);

	/* Parameter 4: mode (type: PT_MODE) */
	evt_test->assert_numeric_param(4, (uint32_t)PPM_S_IXUSR);

	/* Parameter 5: flags (type: PT_FLAGS32) */
	evt_test->assert_numeric_param(5, (uint32_t)(PPM_AT_SYMLINK_NOFOLLOW | PPM_AT_EMPTY_PATH));

	/*=============================== ASSERT PARAMETERS  ===========================*/

	evt_test->assert_num_params_pushed(5);
}
#endif
