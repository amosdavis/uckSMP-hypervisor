/*
 * uck_restore.c - Userspace process restore stub
 *
 * Called by the kernel module (via call_usermodehelper) after receiving
 * a migrated process. Reads serialized state from /run/uck/uck_migrate_state,
 * reconstructs the process (including file-backed VMAs and all threads),
 * and jumps to the saved instruction pointer.
 *
 * State file layout:
 *   struct uck_proc_state_hdr       (header with nr_threads)
 *   __u32 nr_threads
 *   nr_vmas * struct uck_vma_desc
 *   nr_fds  * struct uck_fd_desc
 *   __u64 nr_pages
 *   nr_pages * { __u64 addr; char data[PAGE_SIZE]; }
 *   nr_threads * struct uck_thread_state   (register state per thread)
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <signal.h>
#include <ucontext.h>
#include <errno.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sched.h>
#include <linux/seccomp.h>
#include <linux/filter.h>

#include "uck.h"

/* ---- clone() flags (userspace definitions, match kernel asm/unistd.h) ---- */
#define CLONE_VM         0x00000100
#define CLONE_FS         0x00000200
#define CLONE_FILES      0x00000400
#define CLONE_SIGHAND    0x00000800
#define CLONE_THREAD     0x00010000
#define CLONE_SYSVSEM    0x00040000
#define CLONE_SETTLS     0x00080000
#define CLONE_PARENT_SETTID 0x00100000
#define CLONE_CHILD_CLEARTID 0x02000000
#define CLONE_SIGALL     (CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND| \
                         CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS| \
                         CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID)

#define STACK_SIZE (8 * 1024 * 1024)   /* 8MB stack per cloned thread */

/*
 * Path of the state file written by the kernel module (see uck_migrate.c).
 * It holds sensitive process state (registers, VMA/FD descriptors and page
 * contents) and must never outlive the restore attempt.
 */
#define UCK_MIGRATE_STATE_PATH "/run/uck/uck_migrate_state"

static struct uck_proc_state_hdr state_hdr;

/*
 * Remove the state file.
 *
 * Registered with atexit() once the state file has been opened, so the file
 * is cleaned up on the failure paths that return or exit normally: short
 * reads, allocation failures, mmap and clone failures.
 *
 * It does NOT cover the success path. restore_and_jump() hands control to the
 * migrated process with setcontext(), which restores the register and stack
 * context and never unwinds, so no atexit() handler runs. main() therefore
 * also calls this function explicitly immediately before the jump.
 *
 * Registration is deferred until open() succeeds so a stub that could not
 * open the file never unlinks a file that a concurrent restore may still be
 * reading.
 */
static bool state_file_open;

static void uck_restore_cleanup(void)
{
	if (!state_file_open)
		return;
	unlink(UCK_MIGRATE_STATE_PATH);
}

/* Mirror of kernel struct uck_thread_state (see uck_proc.c / uck_internal.h) */
struct uck_thread_state_restore {
	__u32 tid;
	__u64 ip, sp, flags;
	__u64 ax, bx, cx, dx, si, di, bp;
	__u64 r8, r9, r10, r11, r12, r13, r14, r15;
	__u64 cs, ss;
};

/* Seccomp-bpf filter for restored processes */
static void uck_apply_seccomp_filter(void)
{
	struct sock_filter filter[] = {
		/* Load syscall number */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		/* Block ptrace (101) */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
		/* Block mount (165) */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mount, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
		/* Block reboot (169) */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_reboot, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
		/* Block kexec_load (246) */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kexec_load, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
		/* Block init_module (175) */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_init_module, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
		/* Allow all other syscalls */
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = sizeof(filter) / sizeof(filter[0]),
		.filter = filter,
	};

	prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
	prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

/* Restore saved registers and jump using setcontext (reliable) */
static void restore_and_jump(const struct uck_thread_state_restore *ts)
{
	ucontext_t uc;
	getcontext(&uc);

	/* Populate the machine context from our saved state */
	mcontext_t *mc = &uc.uc_mcontext;
	mc->gregs[REG_RIP] = (greg_t)ts->ip;
	mc->gregs[REG_RSP] = (greg_t)ts->sp;
	mc->gregs[REG_EFL] = (greg_t)ts->flags;
	mc->gregs[REG_RAX] = (greg_t)ts->ax;
	mc->gregs[REG_RBX] = (greg_t)ts->bx;
	mc->gregs[REG_RCX] = (greg_t)ts->cx;
	mc->gregs[REG_RDX] = (greg_t)ts->dx;
	mc->gregs[REG_RSI] = (greg_t)ts->si;
	mc->gregs[REG_RDI] = (greg_t)ts->di;
	mc->gregs[REG_RBP] = (greg_t)ts->bp;
	mc->gregs[REG_R8]  = (greg_t)ts->r8;
	mc->gregs[REG_R9]  = (greg_t)ts->r9;
	mc->gregs[REG_R10] = (greg_t)ts->r10;
	mc->gregs[REG_R11] = (greg_t)ts->r11;
	mc->gregs[REG_R12] = (greg_t)ts->r12;
	mc->gregs[REG_R13] = (greg_t)ts->r13;
	mc->gregs[REG_R14] = (greg_t)ts->r14;
	mc->gregs[REG_R15] = (greg_t)ts->r15;

	setcontext(&uc);
	/* Should not return */
	_exit(99);
}

/* ---- Multithreaded restore: clone child entry point ---- */
struct clone_arg {
	struct uck_thread_state_restore ts;   /* register state for this thread */
	int *child_tid;                        /* set_tid_address location */
	int ready_fd;                          /* write 1 to signal readiness */
};

static int clone_child(void *arg)
{
	struct clone_arg *ca = (struct clone_arg *)arg;

	/* Signal the parent that we're alive (before clobbering registers).
	 * Writing to ready_fd lets the parent know the clone succeeded.
	 */
	if (ca->ready_fd >= 0) {
		char c = 1;
		write(ca->ready_fd, &c, 1);
		close(ca->ready_fd);
	}

	/* Restore this thread's registers and jump */
	restore_and_jump(&ca->ts);

	/* Should not return */
	_exit(99);
	return 0;
}

int main(int argc, char *argv[])
{
	int fd, i;
	ssize_t n;
	struct uck_vma_desc *vmas = NULL;
	struct uck_fd_desc *fds = NULL;
	struct uck_thread_state_restore *threads = NULL;
	int nr_pages = 0;
	int nr_threads = 1;

	/* Clean up the state file on the failure paths that return or exit.
	 * The success path unlinks explicitly before setcontext(); see
	 * uck_restore_cleanup(). */
	fd = open(UCK_MIGRATE_STATE_PATH, O_RDONLY);
	if (fd < 0) {
		perror("uck_restore: open state file");
		return 1;
	}
	state_file_open = true;
	atexit(uck_restore_cleanup);

	/* Read header */
	n = read(fd, &state_hdr, sizeof(state_hdr));
	if (n != sizeof(state_hdr)) {
		fprintf(stderr, "uck_restore: short read on header\n");
		close(fd);
		return 1;
	}

	fprintf(stderr, "uck_restore: restoring pid %u from node %u "
		"(%llu VMAs, %u FDs)\n",
		state_hdr.pid, state_hdr.src_node,
		(unsigned long long)state_hdr.nr_vmas, state_hdr.nr_fds);

	/* Read thread count (written right after the header) */
	n = read(fd, &nr_threads, sizeof(nr_threads));
	if (n != sizeof(nr_threads)) {
		fprintf(stderr, "uck_restore: short read on nr_threads\n");
		close(fd);
		return 1;
	}
	if (nr_threads <= 0)
		nr_threads = 1;

	/* Read VMA descriptors */
	if (state_hdr.nr_vmas > 0) {
		size_t vma_size = state_hdr.nr_vmas * sizeof(struct uck_vma_desc);
		vmas = malloc(vma_size);
		if (!vmas) {
			close(fd);
			return 1;
		}
		n = read(fd, vmas, vma_size);
		if (n != (ssize_t)vma_size) {
			fprintf(stderr, "uck_restore: short read on VMAs\n");
			free(vmas);
			close(fd);
			return 1;
		}
	}

	/* Read FD descriptors */
	if (state_hdr.nr_fds > 0) {
		size_t fd_size = state_hdr.nr_fds * sizeof(struct uck_fd_desc);
		fds = malloc(fd_size);
		if (!fds) {
			free(vmas);
			close(fd);
			return 1;
		}
		n = read(fd, fds, fd_size);
		if (n != (ssize_t)fd_size) {
			fprintf(stderr, "uck_restore: short read on FDs\n");
			free(fds);
			free(vmas);
			close(fd);
			return 1;
		}
	}

	/* Read page count */
	n = read(fd, &nr_pages, sizeof(nr_pages));
	if (n != sizeof(nr_pages))
		nr_pages = 0;

	/* ---- Restore VMAs ---- */
	for (i = 0; i < (int)state_hdr.nr_vmas; i++) {
		struct uck_vma_desc *v = &vmas[i];
		int prot = 0;
		size_t len = v->end - v->start;
		int map_flags;
		int fd_file = -1;

		if (len == 0)
			continue;
		/* Skip special kernel mappings */
		if (v->start >= 0x7ffffffffffff000ULL)
			continue;

		if (v->flags & 0x1) prot |= PROT_READ;  /* VM_READ */
		if (v->flags & 0x2) prot |= PROT_WRITE; /* VM_WRITE */
		if (v->flags & 0x4) prot |= PROT_EXEC;  /* VM_EXEC */

		if (!v->is_anon) {
			/* File-backed VMA: open the file and mmap it */
			if (v->path[0] != '\0') {
				fd_file = open(v->path, O_RDONLY);
				if (fd_file < 0) {
					fprintf(stderr,
						"uck_restore: open %s for VMA %lx-%lx failed: %s\n",
						v->path, (unsigned long)v->start,
						(unsigned long)v->end, strerror(errno));
					/* Continue anyway; we'll still overlay page data */
				}
			}

			map_flags = MAP_PRIVATE | MAP_FIXED;
			if (fd_file >= 0) {
				void *p = mmap((void *)v->start, len,
					       prot, map_flags,
					       fd_file, v->pgoff);
				if (p == MAP_FAILED) {
					fprintf(stderr,
						"uck_restore: file mmap %s %lx-%lx failed: %s\n",
						v->path, (unsigned long)v->start,
						(unsigned long)v->end, strerror(errno));
				}
				close(fd_file);
				fd_file = -1;
			} else {
				/* Fallback: anonymous mapping if file can't be opened */
				void *p = mmap((void *)v->start, len,
					       prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
					       -1, 0);
				if (p == MAP_FAILED) {
					fprintf(stderr,
						"uck_restore: fallback anon mmap %lx-%lx failed: %s\n",
						(unsigned long)v->start,
						(unsigned long)v->end, strerror(errno));
				}
			}
		} else {
			/* Anonymous VMA */
			void *p = mmap((void *)v->start, len,
				       prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
				       -1, 0);
			if (p == MAP_FAILED) {
				fprintf(stderr, "uck_restore: mmap %lx-%lx failed: %s\n",
					(unsigned long)v->start,
					(unsigned long)v->end,
					strerror(errno));
			}
		}
	}

	/* ---- Read and place pages ---- */
	for (i = 0; i < nr_pages; i++) {
		unsigned long addr;
		char page_data[4096];

		n = read(fd, &addr, sizeof(addr));
		if (n != sizeof(addr))
			break;
		n = read(fd, page_data, 4096);
		if (n != 4096)
			break;

		/* Copy page data to the mapped address (overlays file-backed too) */
		memcpy((void *)addr, page_data, 4096);
	}

	/* ---- Read per-thread register states ---- */
	if (state_hdr.nr_vmas > 0 || state_hdr.nr_fds > 0 || nr_pages > 0) {
		/* threads come after pages; we're already positioned correctly */
	}
	threads = calloc(nr_threads, sizeof(*threads));
	if (!threads) {
		fprintf(stderr, "uck_restore: out of memory for thread states\n");
		free(vmas);
		free(fds);
		close(fd);
		return 1;
	}

	for (i = 0; i < nr_threads; i++) {
		n = read(fd, &threads[i], sizeof(threads[i]));
		if (n != (ssize_t)sizeof(threads[i])) {
			fprintf(stderr, "uck_restore: short read on thread %d state\n", i);
			/* Fill remaining with zeros */
			memset(&threads[i], 0, sizeof(threads[i]));
		}
	}

	close(fd);

	/* ---- Restore file descriptors ---- */
	for (i = 0; i < (int)state_hdr.nr_fds; i++) {
		struct uck_fd_desc *f = &fds[i];
		int newfd;

		if (f->path[0] == '\0')
			continue;
		/* Skip special fds */
		if (strncmp(f->path, "/dev/", 5) == 0 ||
		    strncmp(f->path, "/proc/", 6) == 0 ||
		    strncmp(f->path, "pipe:", 5) == 0 ||
		    strncmp(f->path, "socket:", 7) == 0 ||
		    strncmp(f->path, "anon_inode:", 11) == 0)
			continue;

		newfd = open(f->path, f->flags & O_ACCMODE, 0);
		if (newfd < 0)
			continue;

		if (newfd != (int)f->fd_num) {
			dup2(newfd, f->fd_num);
			close(newfd);
		}
		if (f->pos > 0)
			lseek(f->fd_num, f->pos, SEEK_SET);
	}

	free(vmas);
	free(fds);

	fprintf(stderr, "uck_restore: %d threads, jumping main to IP=%llx SP=%llx\n",
		nr_threads,
		(unsigned long long)threads[0].ip,
		(unsigned long long)threads[0].sp);

	/* Remove the state file before jumping.
	 *
	 * This explicit unlink() is required, not redundant: restore_and_jump()
	 * below hands control to the migrated process with setcontext(), which
	 * restores the register/stack context and never unwinds, so the atexit()
	 * handler registered in main() never runs on the success path. The
	 * atexit() handler only covers the failure paths that return or exit
	 * normally (short reads, allocation, mmap and clone failures).
	 */
	uck_restore_cleanup();

	/* Apply seccomp-bpf filter to restrict dangerous syscalls */
	uck_apply_seccomp_filter();

	/* ---- Multithreaded restore ---- */
	/* Block all signals before cloning to avoid races */
	sigset_t set, oldset;
	sigfillset(&set);
	sigprocmask(SIG_BLOCK, &set, &oldset);

	/* Create a pipe for clone children to signal readiness */
	int pipefd[2];
	if (pipe(pipefd) < 0) {
		perror("uck_restore: pipe");
		/* Continue without readiness signaling */
		pipefd[0] = -1;
		pipefd[1] = -1;
	}

	int ready_fd = pipefd[1];

	/* Launch all non-main threads via clone() */
	for (i = 1; i < nr_threads; i++) {
		void *stack = mmap(NULL, STACK_SIZE,
				   PROT_READ | PROT_WRITE,
				   MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK,
				   -1, 0);
		if (stack == MAP_FAILED) {
			fprintf(stderr, "uck_restore: failed to allocate stack for thread %d\n", i);
			continue;
		}

		struct clone_arg *ca = malloc(sizeof(*ca));
		if (!ca) {
			munmap(stack, STACK_SIZE);
			continue;
		}
		ca->ts = threads[i];
		ca->child_tid = NULL;      /* set_tid_address not needed for basic sync */
		ca->ready_fd = ready_fd;

		int flags = CLONE_SIGALL | SIGCHLD;
		pid_t pid = clone(clone_child, stack + STACK_SIZE, flags, ca);
		if (pid < 0) {
			fprintf(stderr, "uck_restore: clone failed for thread %d: %s\n",
				i, strerror(errno));
			free(ca);
			munmap(stack, STACK_SIZE);
			continue;
		}
		fprintf(stderr, "uck_restore: cloned thread %d (tid=%d, ip=%llx)\n",
			i, pid, (unsigned long long)threads[i].ip);
	}

	if (ready_fd >= 0) {
		close(ready_fd);
		/* Wait for each cloned thread to signal readiness */
		char buf;
		for (i = 1; i < nr_threads; i++) {
			ssize_t rn = read(pipefd[0], &buf, 1);
			if (rn <= 0)
				break;
		}
		close(pipefd[0]);
	}

	sigprocmask(SIG_SETMASK, &oldset, NULL);

	/* Restore the main thread's registers and jump */
	restore_and_jump(&threads[0]);

	/* Should not reach here */
	return 1;
}
