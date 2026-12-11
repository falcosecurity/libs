#include "../../event_class/event_class.h"
#include "../../helpers/ia32_upper_bits.h"

#if defined(__NR_socket) && defined(__NR_clone3) && defined(__NR_wait4)

#include <linux/sched.h>
#include <sys/socket.h>

TEST(SyscallExit, socketX) {
	auto evt_test = get_syscall_event_test(__NR_socket, EXIT_EVENT);

	evt_test->enable_capture();

	/*=============================== TRIGGER SYSCALL  ===========================*/

	int domain = 0;
	int type = SOCK_RAW | SOCK_CLOEXEC;
	int protocol = PF_INET;

	/* Here we need to call the `socket` from a child because the main process throws a `socket`
	 * syscall to calibrate the socket file options if we are using the bpf probe.
	 */
	clone_args cl_args = {};
	cl_args.flags = CLONE_FILES;
	cl_args.exit_signal = SIGCHLD;
	pid_t ret_pid = syscall(__NR_clone3, &cl_args, sizeof(cl_args));

	if(ret_pid == 0) {
		/* In this way in the father we know if the call was successful or not. */
		if(syscall(__NR_socket, domain, type, protocol) == -1) {
			exit(EXIT_SUCCESS);
		} else {
			exit(EXIT_FAILURE);
		}
	}

	assert_syscall_state(SYSCALL_SUCCESS, "clone3", ret_pid, NOT_EQUAL, -1);
	/* Catch the child before doing anything else. */
	int status = 0;
	int options = 0;
	assert_syscall_state(SYSCALL_SUCCESS,
	                     "wait4",
	                     syscall(__NR_wait4, ret_pid, &status, options, NULL),
	                     NOT_EQUAL,
	                     -1);

	if(__WEXITSTATUS(status) == EXIT_FAILURE || __WIFSIGNALED(status) != 0) {
		FAIL() << "The socket call is successful while it should fail..." << std::endl;
	}

	/* This is the errno value we expect from the `socket` call. */
	int64_t errno_value = -EAFNOSUPPORT;

	/*=============================== TRIGGER SYSCALL ===========================*/

	evt_test->disable_capture();

	evt_test->assert_event_presence(ret_pid);

	if(HasFatalFailure()) {
		return;
	}

	evt_test->parse_event();

	evt_test->assert_header();

	/*=============================== ASSERT PARAMETERS  ===========================*/

	/* Parameter 1: res (type: PT_ERRNO) */
	evt_test->assert_numeric_param(1, (int64_t)errno_value);

	/* Parameter 2: domain (type: PT_ENUMFLAGS32) */
	evt_test->assert_numeric_param(2, (uint32_t)domain);

	/* Parameter 3: type (type: PT_UINT32) */
	evt_test->assert_numeric_param(3, (uint32_t)type);

	/* Parameter 4: proto (type: PT_UINT32) */
	evt_test->assert_numeric_param(4, (uint32_t)protocol);

	/* Parameter 5: flags (type: PT_FLAGS32) */
	evt_test->assert_numeric_param(5, (uint32_t)PPM_O_CLOEXEC);

	/*=============================== ASSERT PARAMETERS  ===========================*/

	evt_test->assert_num_params_pushed(5);
}
#endif

#if defined(IA32_UPPER_BITS_TESTS) && defined(__NR_socket) && defined(__NR_clone3) && \
        defined(__NR_wait4)
#include <linux/net.h>

/* A 64-bit process issues an ia32 `socketcall(SYS_SOCKET, args)` through `int $0x80` with
 * garbage in the upper 32 bits of the `args` pointer. The kernel reads the argument array at the
 * low 32-bit address: the driver must report those arguments, not the decoy array stored 4 GiB
 * above it.
 */
TEST(SyscallExit, socketX_ia32_socketcall_upper_bits_ignored) {
	if(!ia32_int80_available()) {
		GTEST_SKIP() << "ia32 emulation is not available";
	}

	/* ia32 socketcall arguments are 32-bit. The real call fails (AF_UNSPEC), the decoy would
	 * succeed. */
	uint32_t real_args[3] = {AF_UNSPEC, SOCK_DGRAM, 0};
	uint32_t decoy_args[3] = {AF_UNIX, SOCK_STREAM, 0};
	/* Scoped: `assert_syscall_state()` below can skip the test (`clone3` returning `ENOSYS`). */
	ia32_upper_bits_mapping mapping(real_args, decoy_args, sizeof(real_args));
	if(!mapping.mapped()) {
		GTEST_SKIP() << "cannot map the test pages at their fixed addresses";
	}

	auto evt_test = get_syscall_event_test(__NR_socket, EXIT_EVENT);

	evt_test->enable_capture();

	/*=============================== TRIGGER SYSCALL  ===========================*/

	/* Here we need to call the `socket` from a child because the main process throws a `socket`
	 * syscall to calibrate the socket file options if we are using the bpf probe.
	 */
	/* `assert_syscall_state` skips the test when `errno` is `ENOSYS`, even after a successful
	 * call: clear it so that a stale value cannot skip the test. */
	errno = 0;
	const int no_ia32_exit_code = 77;
	clone_args cl_args = {};
	cl_args.flags = CLONE_FILES;
	cl_args.exit_signal = SIGCHLD;
	pid_t ret_pid = syscall(__NR_clone3, &cl_args, sizeof(cl_args));

	if(ret_pid == 0) {
		long ret = ia32_int80(IA32_NR_SOCKETCALL, SYS_SOCKET, IA32_UPPER_BITS_HIGH_ADDR, 0);
		if(ret == -ENOSYS) {
			exit(no_ia32_exit_code);
		}
		/* The kernel used the real (low) arguments only if the call failed this way. */
		exit(ret == -EAFNOSUPPORT ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	assert_syscall_state(SYSCALL_SUCCESS, "clone3", ret_pid, NOT_EQUAL, -1);
	/* Catch the child before doing anything else. */
	int status = 0;
	int options = 0;
	assert_syscall_state(SYSCALL_SUCCESS,
	                     "wait4",
	                     syscall(__NR_wait4, ret_pid, &status, options, NULL),
	                     NOT_EQUAL,
	                     -1);

	/*=============================== TRIGGER SYSCALL ===========================*/

	evt_test->disable_capture();

	if(!__WIFEXITED(status)) {
		FAIL() << "The child did not exit normally (status " << status << ")" << std::endl;
	}
	if(__WEXITSTATUS(status) == no_ia32_exit_code) {
		GTEST_SKIP() << "ia32 emulation is not available";
	}
	if(__WEXITSTATUS(status) != EXIT_SUCCESS) {
		FAIL() << "The ia32 socketcall did not fail with EAFNOSUPPORT..." << std::endl;
	}

	evt_test->assert_event_presence(ret_pid);

	if(HasFatalFailure()) {
		return;
	}

	evt_test->parse_event();

	evt_test->assert_header();

	/*=============================== ASSERT PARAMETERS  ===========================*/

	/* Parameter 1: res (type: PT_ERRNO) */
	evt_test->assert_numeric_param(1, (int64_t)-EAFNOSUPPORT);

	/* Parameter 2: domain (type: PT_ENUMFLAGS32) */
	evt_test->assert_numeric_param(2, (uint32_t)PPM_AF_UNSPEC);

	/* Parameter 3: type (type: PT_UINT32) */
	evt_test->assert_numeric_param(3, (uint32_t)SOCK_DGRAM);

	/* Parameter 4: proto (type: PT_UINT32) */
	evt_test->assert_numeric_param(4, (uint32_t)0);

	/* Parameter 5: flags (type: PT_FLAGS32) */
	evt_test->assert_numeric_param(5, (uint32_t)0);

	/*=============================== ASSERT PARAMETERS  ===========================*/

	evt_test->assert_num_params_pushed(5);
}
#endif
