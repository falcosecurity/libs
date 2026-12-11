#include "../../event_class/event_class.h"
#include "../../helpers/ia32_upper_bits.h"

#ifdef __NR_poll

#include <poll.h>

TEST(SyscallExit, pollX_success) {
	auto evt_test = get_syscall_event_test(__NR_poll, EXIT_EVENT);

	evt_test->enable_capture();

	/*=============================== TRIGGER SYSCALL  ===========================*/

	struct pollfd fds[2];

	fds[0].fd = -1;
	fds[0].events = POLLIN;
	fds[0].revents = 0;

	fds[1].fd = -10;
	fds[1].events = POLLWRBAND;
	fds[1].revents = 0;

	nfds_t nfds = 2;
	int timeout = 0;

	/* We will use this array for assertions */
	struct fd_poll expected[2];

	expected[0].fd = fds[0].fd;
	/* Here we will catch the returned events `revents`. Since the file descriptor is negative
	 * according to the the `poll` man the `revents` should be `0`.
	 */
	expected[0].flags = 0;

	expected[1].fd = fds[1].fd;
	expected[1].flags = 0;

	assert_syscall_state(SYSCALL_SUCCESS,
	                     "poll",
	                     syscall(__NR_poll, fds, nfds, timeout),
	                     NOT_EQUAL,
	                     -1);

	/*=============================== TRIGGER SYSCALL  ===========================*/

	evt_test->disable_capture();

	evt_test->assert_event_presence();

	if(HasFatalFailure()) {
		return;
	}

	evt_test->parse_event();

	evt_test->assert_header();

	/*=============================== ASSERT PARAMETERS  ===========================*/

	/* Parameter 1: ret (type: PT_FD) */
	/* The return value should be 0 since timeout is `0` and `poll` should
	 * return `0` when timed out before any file descriptors became read.
	 */
	evt_test->assert_numeric_param(1, (int64_t)0);

	/* Parameter 2: fds (type: PT_FDLIST) */
	evt_test->assert_fd_list(2, (struct fd_poll *)&expected, 2);

	/* Parameter 3: timeout (type: PT_INT64) */
	evt_test->assert_numeric_param(3, (int64_t)timeout);

	/*=============================== ASSERT PARAMETERS  ===========================*/

	evt_test->assert_num_params_pushed(3);
}

/* `timeout` is an `int` in the syscall signature, so the kernel only uses the low 32 bits of the
 * register: `0xffffffff` is `-1` (no timeout), and the driver must report it as `-1`, not
 * `4294967295`. A readable pipe makes the call return at once.
 */
TEST(SyscallExit, pollX_negative_timeout) {
	int pipe_fd[2];
	ASSERT_EQ(pipe(pipe_fd), 0);
	ASSERT_EQ(write(pipe_fd[1], "x", 1), 1);

	auto evt_test = get_syscall_event_test(__NR_poll, EXIT_EVENT);

	evt_test->enable_capture();

	/*=============================== TRIGGER SYSCALL  ===========================*/

	struct pollfd fds[1];
	fds[0].fd = pipe_fd[0];
	fds[0].events = POLLIN;
	fds[0].revents = 0;
	unsigned long timeout_reg = (uint32_t)-1;

	/* `assert_syscall_state` skips the test when `errno` is `ENOSYS`, even after a successful
	 * call: clear it so that a stale value cannot skip the test. */
	errno = 0;
	assert_syscall_state(SYSCALL_SUCCESS,
	                     "poll",
	                     syscall(__NR_poll, fds, 1, timeout_reg),
	                     NOT_EQUAL,
	                     -1);

	/*=============================== TRIGGER SYSCALL  ===========================*/

	evt_test->disable_capture();

	close(pipe_fd[0]);
	close(pipe_fd[1]);

	evt_test->assert_event_presence();

	if(HasFatalFailure()) {
		return;
	}

	evt_test->parse_event();

	evt_test->assert_header();

	/*=============================== ASSERT PARAMETERS  ===========================*/

	/* Parameter 1: ret (type: PT_FD) */
	evt_test->assert_numeric_param(1, (int64_t)1);

	/* Parameter 2: fds (type: PT_FDLIST) */
	struct fd_poll expected[1];
	expected[0].fd = pipe_fd[0];
	expected[0].flags = PPM_POLLIN;
	evt_test->assert_fd_list(2, (struct fd_poll *)&expected, 1);

	/* Parameter 3: timeout (type: PT_INT64) */
	evt_test->assert_numeric_param(3, (int64_t)-1);

	/*=============================== ASSERT PARAMETERS  ===========================*/

	evt_test->assert_num_params_pushed(3);
}

#ifdef IA32_UPPER_BITS_TESTS
/* A 64-bit process issues an ia32 `poll` through `int $0x80` with garbage in the upper 32 bits
 * of every argument register. The `fds` array is at the low 32-bit address (a decoy array is 4 GiB
 * above it), and the low half of the `timeout` register is `-1`: the driver must report the real
 * array and `-1`.
 */
TEST(SyscallExit, pollX_ia32_upper_bits_ignored) {
	if(!ia32_int80_available()) {
		GTEST_SKIP() << "ia32 emulation is not available";
	}

	int pipe_fd[2];
	ASSERT_EQ(pipe(pipe_fd), 0);
	ASSERT_EQ(write(pipe_fd[1], "x", 1), 1);

	/* The real array has a readable pipe, so the call returns at once despite the `-1`. */
	struct pollfd real_fds[1] = {{pipe_fd[0], POLLIN, 0}};
	struct pollfd decoy_fds[1] = {{-10, POLLWRBAND, 0}};
	ia32_upper_bits_mapping mapping(real_fds, decoy_fds, sizeof(real_fds));
	if(!mapping.mapped()) {
		close(pipe_fd[0]);
		close(pipe_fd[1]);
		GTEST_SKIP() << "cannot map the test pages at their fixed addresses";
	}

	auto evt_test = get_syscall_event_test(__NR_poll, EXIT_EVENT);

	evt_test->enable_capture();

	/*=============================== TRIGGER SYSCALL  ===========================*/

	long ret = ia32_int80(IA32_NR_POLL,
	                      IA32_UPPER_BITS_HIGH_ADDR,
	                      IA32_UPPER_BITS_GARBAGE | 1,
	                      IA32_UPPER_BITS_GARBAGE | (uint32_t)-1);

	/*=============================== TRIGGER SYSCALL  ===========================*/

	evt_test->disable_capture();

	close(pipe_fd[0]);
	close(pipe_fd[1]);

	if(ret == -ENOSYS) {
		GTEST_SKIP() << "ia32 emulation is not available";
	}
	ASSERT_EQ(ret, 1) << "ia32 poll returned " << ret;

	evt_test->assert_event_presence();

	if(HasFatalFailure()) {
		return;
	}

	evt_test->parse_event();

	evt_test->assert_header();

	/*=============================== ASSERT PARAMETERS  ===========================*/

	/* Parameter 1: ret (type: PT_FD) */
	evt_test->assert_numeric_param(1, (int64_t)1);

	/* Parameter 2: fds (type: PT_FDLIST) */
	struct fd_poll expected[1];
	expected[0].fd = pipe_fd[0];
	expected[0].flags = PPM_POLLIN;
	evt_test->assert_fd_list(2, (struct fd_poll *)&expected, 1);

	/* Parameter 3: timeout (type: PT_INT64) */
	evt_test->assert_numeric_param(3, (int64_t)-1);

	/*=============================== ASSERT PARAMETERS  ===========================*/

	evt_test->assert_num_params_pushed(3);
}
#endif

#endif
