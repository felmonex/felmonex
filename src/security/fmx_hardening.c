#include "felmonex/security.h"
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#define FMX_DENY_SYSCALL(nr_val) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr_val), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

static int install_seccomp_filter(void) {
#if defined(__x86_64__)
    const uint32_t expected_arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#else
    return -ENOSYS;
#endif

    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
        /* Bloquear x32 ABI (bit 0x40000000) para evitar evasion de syscalls */
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
#ifdef SYS_ptrace
        FMX_DENY_SYSCALL(SYS_ptrace),
#endif
#ifdef SYS_process_vm_readv
        FMX_DENY_SYSCALL(SYS_process_vm_readv),
        FMX_DENY_SYSCALL(SYS_process_vm_writev),
#endif
#ifdef SYS_kexec_load
        FMX_DENY_SYSCALL(SYS_kexec_load),
#endif
#ifdef SYS_kexec_file_load
        FMX_DENY_SYSCALL(SYS_kexec_file_load),
#endif
#ifdef SYS_init_module
        FMX_DENY_SYSCALL(SYS_init_module),
        FMX_DENY_SYSCALL(SYS_finit_module),
        FMX_DENY_SYSCALL(SYS_delete_module),
#endif
        FMX_DENY_SYSCALL(SYS_mount),
        FMX_DENY_SYSCALL(SYS_umount2),
        FMX_DENY_SYSCALL(SYS_pivot_root),
        FMX_DENY_SYSCALL(SYS_chroot),
#ifdef SYS_unshare
        FMX_DENY_SYSCALL(SYS_unshare),
        FMX_DENY_SYSCALL(SYS_setns),
#endif
        FMX_DENY_SYSCALL(SYS_reboot),
        FMX_DENY_SYSCALL(SYS_swapon),
        FMX_DENY_SYSCALL(SYS_swapoff),
        FMX_DENY_SYSCALL(SYS_setuid),
        FMX_DENY_SYSCALL(SYS_setgid),
        FMX_DENY_SYSCALL(SYS_setreuid),
        FMX_DENY_SYSCALL(SYS_setregid),
        FMX_DENY_SYSCALL(SYS_setresuid),
        FMX_DENY_SYSCALL(SYS_setresgid),
#ifdef SYS_bpf
        FMX_DENY_SYSCALL(SYS_bpf),
#endif
#ifdef SYS_perf_event_open
        FMX_DENY_SYSCALL(SYS_perf_event_open),
#endif
#ifdef SYS_userfaultfd
        FMX_DENY_SYSCALL(SYS_userfaultfd),
#endif
#ifdef SYS_add_key
        FMX_DENY_SYSCALL(SYS_add_key),
        FMX_DENY_SYSCALL(SYS_request_key),
        FMX_DENY_SYSCALL(SYS_keyctl),
#endif
#ifdef SYS_io_uring_setup
        FMX_DENY_SYSCALL(SYS_io_uring_setup),
        FMX_DENY_SYSCALL(SYS_io_uring_enter),
        FMX_DENY_SYSCALL(SYS_io_uring_register),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(*filter)),
        .filter = filter,
    };
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

int fmx_security_harden_process(void) {
    struct rlimit rl = { 0, 0 };
    (void)setrlimit(RLIMIT_CORE, &rl);
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    (void)prctl(PR_SET_PTRACER, 0, 0, 0, 0);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    if (install_seccomp_filter() != 0) return -2;
    return 0;
}
