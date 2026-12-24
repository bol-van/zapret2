#include "spawn.h"

#if defined(__UCLIBC__) || (defined(__ANDROID__) && __ANDROID_API__ < 28)

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>

extern char **environ;


enum fa_op { FA_CLOSE, FA_DUP2, FA_OPEN };

struct fa_item {
	enum fa_op op;
	int fd;
	int newfd;
	char *path;
	int oflag;
	mode_t mode;
};

struct shim_fa {
	struct fa_item *items;
	size_t count;
	size_t cap;
};


struct shim_attr {
	short flags;
	pid_t pgroup;
	sigset_t sigdefault;
	sigset_t sigmask;
	int schedpolicy;
	struct sched_param schedparam;
};

static struct shim_attr *get_attr(const posix_spawnattr_t *attr) {
	struct shim_attr *s;
	memcpy(&s, attr, sizeof(s));
	return s;
}

static void set_attr(posix_spawnattr_t *attr, struct shim_attr *s) {
	memset(attr, 0, sizeof(*attr));
	memcpy(attr, &s, sizeof(s));
}
static struct shim_fa *get_fa(const posix_spawn_file_actions_t *fa) {
	struct shim_fa *s;
	memcpy(&s, fa, sizeof(s));
	return s;
}
static void set_fa(posix_spawn_file_actions_t *fa, struct shim_fa *s) {
	memset(fa, 0, sizeof(*fa));
	memcpy(fa, &s, sizeof(s));
}
static int add_item(posix_spawn_file_actions_t *fa, struct fa_item it) {
	struct shim_fa *s = get_fa(fa);
	if (!s) return EINVAL;
	if (s->count == s->cap) {
		size_t ncap = s->cap ? s->cap * 2 : 8;
		struct fa_item *nitems = realloc(s->items, ncap * sizeof(*nitems));
		if (!nitems) return ENOMEM;
		s->items = nitems;
		s->cap = ncap;
	}
	s->items[s->count++] = it;
	return 0;
}


#ifdef __ANDROID__


int posix_spawnattr_init(posix_spawnattr_t *attr) {
	struct shim_attr *s = calloc(1, sizeof(*s));
	if (!s) return ENOMEM;
	sigemptyset(&s->sigdefault);
	sigemptyset(&s->sigmask);
	set_attr(attr, s);
	return 0;
}

int posix_spawnattr_destroy(posix_spawnattr_t *attr) {
	struct shim_attr *s = get_attr(attr);
	free(s);
	set_attr(attr, NULL);
	return 0;
}

int posix_spawnattr_setflags(posix_spawnattr_t *attr, short flags) {
	struct shim_attr *s = get_attr(attr);
	if (!s) return EINVAL;
	s->flags = flags;
	return 0;
}

int posix_spawnattr_getflags(const posix_spawnattr_t *attr, short *flags) {
	struct shim_attr *s = get_attr(attr);
	if (!s || !flags) return EINVAL;
	*flags = s->flags;
	return 0;
}

int posix_spawnattr_setpgroup(posix_spawnattr_t *attr, pid_t pgroup) {
	struct shim_attr *s = get_attr(attr);
	if (!s) return EINVAL;
	s->pgroup = pgroup;
	return 0;
}

int posix_spawnattr_getpgroup(const posix_spawnattr_t *attr, pid_t *pgroup) {
	struct shim_attr *s = get_attr(attr);
	if (!s || !pgroup) return EINVAL;
	*pgroup = s->pgroup;
	return 0;
}

int posix_spawnattr_setsigdefault(posix_spawnattr_t *attr, const sigset_t *sigdefault) {
	struct shim_attr *s = get_attr(attr);
	if (!s || !sigdefault) return EINVAL;
	s->sigdefault = *sigdefault;
	return 0;
}

int posix_spawnattr_getsigdefault(const posix_spawnattr_t *attr, sigset_t *sigdefault) {
	struct shim_attr *s = get_attr(attr);
	if (!s || !sigdefault) return EINVAL;
	*sigdefault = s->sigdefault;
	return 0;
}

int posix_spawnattr_setsigmask(posix_spawnattr_t *attr, const sigset_t *sigmask) {
	struct shim_attr *s = get_attr(attr);
	if (!s || !sigmask) return EINVAL;
	s->sigmask = *sigmask;
	return 0;
}

int posix_spawnattr_getsigmask(const posix_spawnattr_t *attr, sigset_t *sigmask) {
	struct shim_attr *s = get_attr(attr);
	if (!s || !sigmask) return EINVAL;
	*sigmask = s->sigmask;
	return 0;
}

int posix_spawnattr_getschedpolicy(const posix_spawnattr_t *attr, int *schedpolicy) {
	struct shim_attr *s = get_attr(attr);
	if (!s || !schedpolicy) return EINVAL;
	*schedpolicy = s->schedpolicy;
	return 0;
}

int posix_spawnattr_setschedpolicy(posix_spawnattr_t *attr, int schedpolicy) {
	struct shim_attr *s = get_attr(attr);
	if (!s) return EINVAL;
	s->schedpolicy = schedpolicy;
	return 0;
}

int posix_spawnattr_getschedparam(const posix_spawnattr_t *attr, struct sched_param *schedparam) {
	struct shim_attr *s = get_attr(attr);
	if (!s || !schedparam) return EINVAL;
	*schedparam = s->schedparam;
	return 0;
}

int posix_spawnattr_setschedparam(posix_spawnattr_t *attr, const struct sched_param *schedparam) {
	struct shim_attr *s = get_attr(attr);
	if (!s || !schedparam) return EINVAL;
	s->schedparam = *schedparam;
	return 0;
}

int posix_spawn_file_actions_init(posix_spawn_file_actions_t *fa) {
	struct shim_fa *s = calloc(1, sizeof(*s));
	if (!s) return ENOMEM;
	set_fa(fa, s);
	return 0;
}

int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *fa) {
	struct shim_fa *s = get_fa(fa);
	size_t i;
	if (!s) return 0;
	for (i = 0; i < s->count; i++) free(s->items[i].path);
	free(s->items);
	free(s);
	set_fa(fa, NULL);
	return 0;
}

#endif


int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *fa, int fd) {
	struct fa_item it = { .op = FA_CLOSE,.fd = fd };
	return add_item(fa, it);
}

int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *fa, int fd, int newfd) {
	struct fa_item it = { .op = FA_DUP2,.fd = fd,.newfd = newfd };
	return add_item(fa, it);
}

int posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *fa, int fd,
	const char *path, int oflag, mode_t mode) {
	char *dup_path = strdup(path);
	if (!dup_path) return ENOMEM;
	struct fa_item it = { .op = FA_OPEN,.fd = fd,.path = dup_path,.oflag = oflag,.mode = mode };
	return add_item(fa, it);
}


static int apply_attr(const struct shim_attr *a) {
	if (a->flags & POSIX_SPAWN_SETSIGDEF) {
		struct sigaction sa;
		int sig;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = SIG_DFL;
		for (sig = 1; sig < NSIG; sig++) {
			if (sigismember(&a->sigdefault, sig) == 1) {
				if (sigaction(sig, &sa, NULL) < 0 && errno != EINVAL) return -1;
			}
		}
	}
	if (a->flags & POSIX_SPAWN_SETSIGMASK) {
		if (sigprocmask(SIG_SETMASK, &a->sigmask, NULL) < 0) return -1;
	}
#ifdef POSIX_SPAWN_SETSID
	if (a->flags & POSIX_SPAWN_SETSID) {
		if (setsid() < 0) return -1;
	}
#endif
	else if (a->flags & POSIX_SPAWN_SETPGROUP) {
		if (setpgid(0, a->pgroup) < 0) return -1;
	}
	if (a->flags & POSIX_SPAWN_SETSCHEDULER) {
		if (sched_setscheduler(0, a->schedpolicy, &a->schedparam) < 0) return -1;
	}
	else if (a->flags & POSIX_SPAWN_SETSCHEDPARAM) {
		if (sched_setparam(0, &a->schedparam) < 0) return -1;
	}
	if (a->flags & POSIX_SPAWN_RESETIDS) {
		if (setegid(getgid()) < 0) return -1;
		if (seteuid(getuid()) < 0) return -1;
	}
	return 0;
}

static int do_spawn(pid_t *pid, const char *file,
	const posix_spawn_file_actions_t *fa,
	const posix_spawnattr_t *attrp,
	char *const argv[], char *const envp[], int use_path) {
	pid_t p = fork();
	if (p < 0) return errno;
	if (p == 0) {
		if (attrp) {
			struct shim_attr *a = get_attr(attrp);
			if (a && apply_attr(a) < 0) _exit(127);
		}
		if (fa) {
			struct shim_fa *s = get_fa(fa);
			size_t i;
			for (i = 0; s && i < s->count; i++) {
				struct fa_item *it = &s->items[i];
				if (it->op == FA_CLOSE) {
					close(it->fd);
				}
				else if (it->op == FA_DUP2) {
					if (dup2(it->fd, it->newfd) < 0) _exit(127);
				}
				else if (it->op == FA_OPEN) {
					int nfd = open(it->path, it->oflag, it->mode);
					if (nfd < 0) _exit(127);
					if (nfd != it->fd) {
						if (dup2(nfd, it->fd) < 0) _exit(127);
						close(nfd);
					}
				}
			}
		}
		char **target_env = envp ? (char **)envp : environ;
		if (use_path) {
			environ = target_env;
			execvp(file, argv);
		}
		else {
			execve(file, argv, target_env);
		}
		_exit(127);
	}
	if (pid) *pid = p;
	return 0;
}

int posix_spawn(pid_t *pid, const char *path,
	const posix_spawn_file_actions_t *fa,
	const posix_spawnattr_t *attrp,
	char *const argv[], char *const envp[]) {
	return do_spawn(pid, path, fa, attrp, argv, envp, 0);
}

int posix_spawnp(pid_t *pid, const char *file,
	const posix_spawn_file_actions_t *fa,
	const posix_spawnattr_t *attrp,
	char *const argv[], char *const envp[]) {
	return do_spawn(pid, file, fa, attrp, argv, envp, 1);
}

#endif
