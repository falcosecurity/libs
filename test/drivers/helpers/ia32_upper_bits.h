#pragma once

/* `ENABLE_IA32_TESTS` is defined by CMake on x86_64 hosts when the ia32 tests are enabled. */
#if defined(__x86_64__) && defined(ENABLE_IA32_TESTS)
#define IA32_UPPER_BITS_TESTS

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

/* Helpers to issue ia32 syscalls (`int $0x80`) from a 64-bit process with garbage in the upper
 * 32 bits of the argument registers. The kernel only uses the low 32 bits of each argument
 * register for ia32 syscalls, so the drivers must do the same.
 *
 * For pointer arguments we map two pages 4 GiB apart: the low one holds the data the kernel will
 * really use, the high one holds a decoy that a driver following the full 64-bit register would
 * report instead.
 */
#define IA32_UPPER_BITS_LOW_ADDR 0x10000000UL
#define IA32_UPPER_BITS_HIGH_ADDR (IA32_UPPER_BITS_LOW_ADDR + 0x100000000UL)
#define IA32_UPPER_BITS_GARBAGE 0xdeadbeef00000000UL
#define IA32_UPPER_BITS_PAGE_SIZE 4096

/* i386 syscall numbers (arch/x86/entry/syscalls/syscall_32.tbl). */
#define IA32_NR_OPEN 5
#define IA32_NR_GETPID 20
#define IA32_NR_LSEEK 19
#define IA32_NR_POLL 168
#define IA32_NR_SOCKETCALL 102
#define IA32_NR_TIMERFD_CREATE 322 /* the x86-64 `execveat` number */

/* Map the two pages and copy `len` bytes of `real` into the low one and of `decoy` into the high
 * one. Returns `false` if the fixed addresses are not available. */
static inline bool ia32_upper_bits_map(const void* real, const void* decoy, size_t len) {
	if(len > IA32_UPPER_BITS_PAGE_SIZE) {
		return false;
	}
	int fl = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
	void* lo = mmap((void*)IA32_UPPER_BITS_LOW_ADDR,
	                IA32_UPPER_BITS_PAGE_SIZE,
	                PROT_READ | PROT_WRITE,
	                fl,
	                -1,
	                0);
	if(lo != (void*)IA32_UPPER_BITS_LOW_ADDR) {
		if(lo != MAP_FAILED) {
			munmap(lo, IA32_UPPER_BITS_PAGE_SIZE);
		}
		return false;
	}
	void* hi = mmap((void*)IA32_UPPER_BITS_HIGH_ADDR,
	                IA32_UPPER_BITS_PAGE_SIZE,
	                PROT_READ | PROT_WRITE,
	                fl,
	                -1,
	                0);
	if(hi != (void*)IA32_UPPER_BITS_HIGH_ADDR) {
		if(hi != MAP_FAILED) {
			munmap(hi, IA32_UPPER_BITS_PAGE_SIZE);
		}
		munmap(lo, IA32_UPPER_BITS_PAGE_SIZE);
		return false;
	}
	memcpy(lo, real, len);
	memcpy(hi, decoy, len);
	return true;
}

/* Same as `ia32_upper_bits_map()` for two NUL-terminated strings. */
static inline bool ia32_upper_bits_map_strings(const char* real, const char* decoy) {
	char real_buf[IA32_UPPER_BITS_PAGE_SIZE] = {};
	char decoy_buf[IA32_UPPER_BITS_PAGE_SIZE] = {};
	strncpy(real_buf, real, sizeof(real_buf) - 1);
	strncpy(decoy_buf, decoy, sizeof(decoy_buf) - 1);
	return ia32_upper_bits_map(real_buf, decoy_buf, sizeof(real_buf));
}

static inline void ia32_upper_bits_unmap() {
	munmap((void*)IA32_UPPER_BITS_LOW_ADDR, IA32_UPPER_BITS_PAGE_SIZE);
	munmap((void*)IA32_UPPER_BITS_HIGH_ADDR, IA32_UPPER_BITS_PAGE_SIZE);
}

/* Scoped `ia32_upper_bits_map()`: the pages are unmapped when the object goes out of scope, also
 * when the test returns early (e.g. `GTEST_SKIP()` or a fatal assertion). Otherwise the fixed
 * addresses would stay taken, and every later test needing them would be skipped. */
class ia32_upper_bits_mapping {
public:
	ia32_upper_bits_mapping(const void* real, const void* decoy, size_t len):
	        m_mapped(ia32_upper_bits_map(real, decoy, len)) {}
	~ia32_upper_bits_mapping() {
		if(m_mapped) {
			ia32_upper_bits_unmap();
		}
	}
	ia32_upper_bits_mapping(const ia32_upper_bits_mapping&) = delete;
	ia32_upper_bits_mapping& operator=(const ia32_upper_bits_mapping&) = delete;

	bool mapped() const { return m_mapped; }

private:
	bool m_mapped;
};

/* ia32 syscall `nr` through `int $0x80` with the given full 64-bit `rbx`, `rcx` and `rdx`.
 * Returns the raw syscall return value (`-errno` on failure). */
static inline long ia32_int80(long nr, unsigned long bx, unsigned long cx, unsigned long dx) {
	long ret;
	__asm__ volatile("int $0x80"
	                 : "=a"(ret)
	                 : "a"(nr), "b"(bx), "c"(cx), "d"(dx)
	                 : "memory", "r8", "r9", "r10", "r11");
	return ret;
}

/* Without ia32 emulation (`CONFIG_IA32_EMULATION=n` or `ia32_emulation=0`) the kernel does not
 * install the `int $0x80` gate, and the instruction raises SIGSEGV instead of returning
 * `-ENOSYS`. Probe it in a child so that a missing gate cannot kill the test process. */
static inline bool ia32_int80_available() {
	pid_t pid = fork();
	if(pid == 0) {
		_exit(ia32_int80(IA32_NR_GETPID, 0, 0, 0) > 0 ? EXIT_SUCCESS : EXIT_FAILURE);
	}
	if(pid < 0) {
		return false;
	}
	int status = 0;
	if(waitpid(pid, &status, 0) != pid) {
		return false;
	}
	return WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS;
}

#endif /* __x86_64__ && ENABLE_IA32_TESTS */
