#include "../../event_class/event_class.h"
#include "../../helpers/ia32_upper_bits.h"

#ifdef __NR_lseek
TEST(SyscallExit, lseekX) {
	auto evt_test = get_syscall_event_test(__NR_lseek, EXIT_EVENT);

	evt_test->enable_capture();

	/*=============================== TRIGGER SYSCALL  ===========================*/

	int fd = -1;
	off_t offset = 7;
	int whence = SEEK_SET;
	assert_syscall_state(SYSCALL_FAILURE, "lseek", syscall(__NR_lseek, fd, offset, whence));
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

	/* Parameter 2: fd (type: PT_FD) */
	evt_test->assert_numeric_param(2, (int64_t)fd);

	/* Parameter 3: offset (type: PT_UINT64) */
	evt_test->assert_numeric_param(3, (uint64_t)offset);

	/* Parameter 4: whence (type: PT_ENUMFLAGS8) */
	evt_test->assert_numeric_param(4, (uint8_t)PPM_SEEK_SET);

	/*=============================== ASSERT PARAMETERS  ===========================*/

	evt_test->assert_num_params_pushed(4);
}
#endif

#if defined(IA32_UPPER_BITS_TESTS) && defined(__NR_lseek)
/* A 64-bit process issues an ia32 `lseek` through `int $0x80` with garbage in the upper 32 bits
 * of the `fd` and `offset` registers. The kernel only uses the low 32 bits and reads the offset
 * as a signed 32-bit value (`compat_off_t`): the driver must report `fd` and `-1`.
 */
TEST(SyscallExit, lseekX_ia32_upper_bits_ignored) {
	if(!ia32_int80_available()) {
		GTEST_SKIP() << "ia32 emulation is not available";
	}

	/* `assert_syscall_state` skips the test when `errno` is `ENOSYS`, even after a successful
	 * call: clear it so that a stale value cannot skip the test. */
	errno = 0;
	/* `/dev/null` accepts any offset, so the call succeeds. */
	int fd = open("/dev/null", O_RDONLY);
	assert_syscall_state(SYSCALL_SUCCESS, "open", fd, NOT_EQUAL, -1);

	auto evt_test = get_syscall_event_test(__NR_lseek, EXIT_EVENT);

	evt_test->enable_capture();

	/*=============================== TRIGGER SYSCALL  ===========================*/

	long ret = ia32_int80(IA32_NR_LSEEK,
	                      IA32_UPPER_BITS_GARBAGE | (uint32_t)fd,
	                      IA32_UPPER_BITS_GARBAGE | (uint32_t)-1,
	                      SEEK_SET);

	/*=============================== TRIGGER SYSCALL ===========================*/

	evt_test->disable_capture();

	close(fd);

	if(ret == -ENOSYS) {
		GTEST_SKIP() << "ia32 emulation is not available";
	}
	ASSERT_GE(ret, 0) << "ia32 lseek failed with errno " << -ret;

	evt_test->assert_event_presence();

	if(HasFatalFailure()) {
		return;
	}

	evt_test->parse_event();

	evt_test->assert_header();

	/*=============================== ASSERT PARAMETERS  ===========================*/

	/* Parameter 1: res (type: PT_ERRNO) */
	evt_test->assert_numeric_param(1, (int64_t)ret);

	/* Parameter 2: fd (type: PT_FD) */
	evt_test->assert_numeric_param(2, (int64_t)fd);

	/* Parameter 3: offset (type: PT_UINT64) */
	evt_test->assert_numeric_param(3, (uint64_t)(int64_t)-1);

	/* Parameter 4: whence (type: PT_ENUMFLAGS8) */
	evt_test->assert_numeric_param(4, (uint8_t)PPM_SEEK_SET);

	/*=============================== ASSERT PARAMETERS  ===========================*/

	evt_test->assert_num_params_pushed(4);
}
#endif
