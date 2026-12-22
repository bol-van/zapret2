#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include "sec.h"
#include <unistd.h>
#include <fcntl.h>
#include <grp.h>
#include <errno.h>

#include "params.h"

#ifdef __linux__

#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/securebits.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
// __X32_SYSCALL_BIT defined in linux/unistd.h
#include <linux/unistd.h>
#include <syscall.h>

/************ SECCOMP ************/

// block most of the undesired syscalls to harden against code execution
static long blocked_syscalls[] = {
#ifdef SYS_execv
SYS_execv,
#endif
SYS_execve,
#ifdef SYS_execveat
SYS_execveat,
#endif
#ifdef SYS_exec_with_loader
SYS_exec_with_loader,
#endif
#ifdef SYS_osf_execve
SYS_osf_execve,
#endif
#ifdef SYS_unshare
SYS_unshare,
#endif
#ifdef SYS_setns
SYS_setns,
#endif
#ifdef SYS_bpf
SYS_bpf,
#endif
#ifdef SYS_io_uring_setup
SYS_io_uring_setup,
#endif
#ifdef SYS_io_uring_enter
SYS_io_uring_enter,
#endif
#ifdef SYS_io_uring_register
SYS_io_uring_register,
#endif
#ifdef SYS_userfaultfd
SYS_userfaultfd,
#endif
#ifdef SYS_memfd_create
SYS_memfd_create,
#endif
SYS_mount,SYS_umount2,
#ifdef SYS_oldmount
SYS_oldumount,
#endif
#ifdef SYS_mount_setattr
SYS_mount_setattr,
#endif
#ifdef SYS_move_mount
SYS_move_mount,
#endif
#ifdef SYS_fsmount
SYS_fsmount,
#endif
#ifdef SYS_fsopen
SYS_fsopen,
#endif
#ifdef SYS_fsconfig
SYS_fsconfig,
#endif
#ifdef SYS_fsmount
SYS_fsmount,
#endif
#ifdef SYS_fspick
SYS_fspick,
#endif
SYS_chroot,SYS_pivot_root,
SYS_fchmod,SYS_fchmodat,
#ifdef SYS_chmod
SYS_chmod,
#endif
#ifdef SYS_chown
SYS_chown,
#endif
#ifdef SYS_chown32
SYS_chown32,
#endif
SYS_fchown,
#ifdef SYS_fchown32
SYS_fchown32,
#endif
#ifdef SYS_lchown
SYS_lchown,
#endif
#ifdef SYS_lchown32
SYS_lchown32,
#endif
SYS_fchownat,
#ifdef SYS_symlink
SYS_symlink,
#endif
SYS_symlinkat,
#ifdef SYS_link
SYS_link,
#endif
SYS_linkat,
#ifdef SYS_mknod
SYS_mknod,
#endif
SYS_mknodat,
#ifdef SYS_mkdir
SYS_mkdir,
#endif
SYS_mkdirat,
#ifdef SYS_rmdir
SYS_rmdir,
#endif
#ifdef SYS_readdir
SYS_readdir,
#endif
#ifdef SYS_process_vm_readv
SYS_process_vm_readv,
#endif
#ifdef SYS_process_vm_writev
SYS_process_vm_writev,
#endif
#ifdef SYS_process_madvise
SYS_process_madvise,
#endif
#ifdef SYS_tkill
SYS_tkill,
#endif
#ifdef SYS_tgkill
SYS_tgkill,
#endif
SYS_kill, SYS_ptrace
};
#define BLOCKED_SYSCALL_COUNT (sizeof(blocked_syscalls)/sizeof(*blocked_syscalls))

static long blocked_dirlist[] = {
#ifdef SYS_getdents
SYS_getdents,
#endif
#ifdef SYS_getdents64
SYS_getdents64,
#endif
};

#define BLOCKED_DIRLIST_COUNT (sizeof(blocked_dirlist)/sizeof(*blocked_dirlist))

static void set_filter(struct sock_filter *filter, __u16 code, __u8 jt, __u8 jf, __u32 k)
{
	filter->code = code;
	filter->jt = jt;
	filter->jf = jf;
	filter->k = k;
}
// deny all blocked syscalls
static bool set_seccomp(bool need_dir)
{
#ifdef __X32_SYSCALL_BIT
 #define SECCOMP_PROG_SIZE_BASE (6 + BLOCKED_SYSCALL_COUNT)
#else
 #define SECCOMP_PROG_SIZE_BASE (5 + BLOCKED_SYSCALL_COUNT)
#endif
#define SECCOMP_PROG_SIZE_FULL (SECCOMP_PROG_SIZE_BASE + BLOCKED_DIRLIST_COUNT)

	struct sock_filter sockf[SECCOMP_PROG_SIZE_FULL];
	struct sock_fprog prog = { .len = SECCOMP_PROG_SIZE_BASE, .filter = sockf };
	int i,idx=0;
	int total_blocked = BLOCKED_SYSCALL_COUNT;

	if (!need_dir)
	{
		total_blocked += BLOCKED_DIRLIST_COUNT;
		prog.len = SECCOMP_PROG_SIZE_FULL;
	}

	set_filter(&prog.filter[idx++], BPF_LD + BPF_W + BPF_ABS, 0, 0, arch_nr);
#ifdef __X32_SYSCALL_BIT
	// x86 only
	set_filter(&prog.filter[idx++], BPF_JMP + BPF_JEQ + BPF_K, 0, 3 + total_blocked, ARCH_NR); // fail
	set_filter(&prog.filter[idx++], BPF_LD + BPF_W + BPF_ABS, 0, 0, syscall_nr);
	set_filter(&prog.filter[idx++], BPF_JMP + BPF_JGT + BPF_K, 1 + total_blocked, 0, __X32_SYSCALL_BIT - 1); // fail
#else
	set_filter(&prog.filter[idx++], BPF_JMP + BPF_JEQ + BPF_K, 0, 2 + total_blocked, ARCH_NR); // fail
	set_filter(&prog.filter[idx++], BPF_LD + BPF_W + BPF_ABS, 0, 0, syscall_nr);
#endif

/*
	// ! THIS IS NOT WORKING BECAUSE perror() in glibc dups() stderr
	set_filter(&prog.filter[idx++], BPF_JMP + BPF_JEQ + BPF_K, 0, 3, SYS_write); // special check for write call
	set_filter(&prog.filter[idx++], BPF_LD + BPF_W + BPF_ABS, 0, 0, syscall_arg(0)); // fd
	set_filter(&prog.filter[idx++], BPF_JMP + BPF_JGT + BPF_K, 2 + BLOCKED_SYSCALL_COUNT, 0, 2); // 1 - stdout, 2 - stderr. greater are bad
	set_filter(&prog.filter[idx++], BPF_LD + BPF_W + BPF_ABS, 0, 0, syscall_nr); // reload syscall_nr
*/
	for(i=0 ; i<BLOCKED_SYSCALL_COUNT ; i++)
		set_filter(&prog.filter[idx++], BPF_JMP + BPF_JEQ + BPF_K, total_blocked - i, 0, blocked_syscalls[i]);
	if (!need_dir)
		for(i=0 ; i<BLOCKED_DIRLIST_COUNT ; i++)
			set_filter(&prog.filter[idx++], BPF_JMP + BPF_JEQ + BPF_K, BLOCKED_DIRLIST_COUNT - i, 0, blocked_dirlist[i]);

	set_filter(&prog.filter[idx++], BPF_RET + BPF_K, 0, 0, SECCOMP_RET_ALLOW); // success case
	set_filter(&prog.filter[idx++], BPF_RET + BPF_K, 0, 0, SECCOMP_RET_KILL); // fail case

	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) >= 0;
}

bool sec_harden(bool need_dir)
{
	bool bRes = true;
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
	{
		DLOG_PERROR("PR_SET_NO_NEW_PRIVS(prctl)");
		bRes = false;
	}
#if ARCH_NR!=0
	if (!set_seccomp(need_dir))
	{
		DLOG_PERROR("seccomp");
		if (errno==EINVAL) DLOG_ERR("seccomp: this can be safely ignored if kernel does not support seccomp\n");
		bRes = false;
	}
#endif
	return bRes;
}




bool checkpcap(uint64_t caps)
{
	if (!caps) return true; // no special caps reqd

	struct __user_cap_header_struct ch = {_LINUX_CAPABILITY_VERSION_3, getpid()};
	struct __user_cap_data_struct cd[2];
	uint32_t c0 = (uint32_t)caps;
	uint32_t c1 = (uint32_t)(caps>>32);

	return !capget(&ch,cd) && (cd[0].effective & c0)==c0 && (cd[1].effective & c1)==c1;
}
bool setpcap(uint64_t caps)
{
	struct __user_cap_header_struct ch = {_LINUX_CAPABILITY_VERSION_3, getpid()};
	struct __user_cap_data_struct cd[2];
	
	cd[0].effective = cd[0].permitted = (uint32_t)caps;
	cd[0].inheritable = 0;
	cd[1].effective = cd[1].permitted = (uint32_t)(caps>>32);
	cd[1].inheritable = 0;

	return !capset(&ch,cd);
}
int getmaxcap(void)
{
	int maxcap = CAP_LAST_CAP;
	FILE *F = fopen("/proc/sys/kernel/cap_last_cap", "r");
	if (F)
	{
		int n = fscanf(F, "%d", &maxcap);
		fclose(F);
	}
	return maxcap;

}
bool dropcaps(bool need_net_admin, bool need_ptrace)
{
	uint64_t caps =
		(1ULL<<CAP_NET_RAW) |
		(need_net_admin ? (1ULL<<CAP_NET_ADMIN) : 0) |
		(need_ptrace ? (1ULL<<CAP_SYS_PTRACE) | (1ULL<<CAP_DAC_READ_SEARCH) : 0);
	int maxcap = getmaxcap();

	if (setpcap(caps|(1ULL<<CAP_SETPCAP)))
	{
		for (int cap = 0; cap <= maxcap; cap++)
		{
			if (prctl(PR_CAPBSET_DROP, cap)<0)
			{
				DLOG_ERR("could not drop bound cap %d\n", cap);
				DLOG_PERROR("cap_drop_bound");
			}
		}
	}
	// now without CAP_SETPCAP
	if (!setpcap(caps))
	{
		DLOG_PERROR("setpcap");
		return checkpcap(caps);
	}
	return true;
}

#endif // __linux__

#ifndef __CYGWIN__

#ifdef __linux__

// user netns check
static bool is_setgroups_denied(void)
{
	char buf[16];
	int fd = open("/proc/self/setgroups", O_RDONLY);
	if (fd < 0) return false; // old kernel
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n > 0)
	{
		buf[n] = 0;
		if (strncmp(buf, "deny", 4) == 0) return true;
	}
	return false;
}

#endif


bool can_drop_root(void)
{
#ifdef __linux__
	// has some caps
	return checkpcap((1ULL<<CAP_SETUID)|(1ULL<<CAP_SETGID)) && !is_setgroups_denied();
#else
	// effective root
	return !geteuid();
#endif
}

bool droproot(uid_t uid, const char *user, const gid_t *gid, int gid_count)
{
	if (gid_count<1)
	{
		DLOG_ERR("droproot: no groups specified");
		return false;
	}
#ifdef __linux__
	if (prctl(PR_SET_KEEPCAPS, 1L))
	{
		int e=errno;
		// if SECBIT_NO_SETUID_FIXUP is set PR_SET_KEEPCAPS is not necessary
		int bits = prctl(PR_GET_SECUREBITS);
		if (bits<0 || !(bits & SECBIT_NO_SETUID_FIXUP))
		{
			errno=e;
			DLOG_PERROR("prctl(PR_SET_KEEPCAPS)");
			return false;
		}
	}
#endif
	if (user)
	{
		// macos has strange supp gid handling. they cache only 16 groups and fail setgroups if more than 16 gids specified.
		// better to leave it to the os
		if (initgroups(user,gid[0]))
		{
			DLOG_PERROR("initgroups");
			return false;
		}
	}
	else
	{
		if (setgroups(gid_count,gid))
		{
			DLOG_PERROR("setgroups");
			return false;
		}
	}
	if (setgid(gid[0]))
	{
		DLOG_PERROR("setgid");
		return false;
	}
	if (setuid(uid))
	{
		DLOG_PERROR("setuid");
		return false;
	}
	return true;
}

void print_id(void)
{
 int i,N;
 gid_t g[128];

 DLOG_CONDUP("Running as UID=%u GID=",getuid());
 N=getgroups(sizeof(g)/sizeof(*g),g);
 if (N>0)
 {
	for(i=0;i<N;i++)
		DLOG_CONDUP(i==(N-1) ? "%u" : "%u,", g[i]);
	DLOG_CONDUP("\n");
 }
 else
	DLOG_CONDUP("%u\n",getgid());
}

#endif



void daemonize(void)
{
	int pid;
	char cwd[PATH_MAX];

	if (!getcwd(cwd, sizeof(cwd)))
	{
		DLOG_PERROR("getcwd");
		*cwd=0;
	}

	pid = fork();
	if (pid == -1)
	{
		DLOG_PERROR("fork");
		exit(20);
	}
	else if (pid != 0)
		exit(0);

	if (*cwd && chdir(cwd)<0)
		DLOG_PERROR("chdir");

	if (setsid() == -1)
	{
		DLOG_PERROR("setsid");
		exit(21);
	}
	if (close(STDIN_FILENO)<0 && errno!=EBADF)
	{
		DLOG_PERROR("close(stdin)");
		exit(22);
	}
	if (close(STDOUT_FILENO)<0 && errno!=EBADF)
	{
		DLOG_PERROR("close(stdout)");
		exit(22);
	}
	if (close(STDERR_FILENO)<0 && errno!=EBADF)
	{
		DLOG_PERROR("close(stderr)");
		exit(22);
	}
	/* redirect fd's 0,1,2 to /dev/null */
	/* stdin */
	if (open("/dev/null", O_RDWR)<0)
	{
		// will work only if debug not to console
		DLOG_PERROR("open(stdin)");
		exit(23);
	}
	/* stdout */
	if (dup(0)<0)
	{
		// will work only if debug not to console
		DLOG_PERROR("dup(stdout)");
		exit(24);
	}
	/* stderror */
	if (dup(0)<0)
	{
		// will work only if debug not to console
		DLOG_PERROR("dup(stderr)");
		exit(25);
	}
}

bool writepid(const char *filename)
{
	FILE *F;
	if (!(F = fopen(filename, "w")))
		return false;
	fprintf(F, "%d", getpid());
	fclose(F);
	return true;
}
