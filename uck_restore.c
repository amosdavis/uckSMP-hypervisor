// SPDX-License-Identifier: GPL-2.0
/*
 * uck_restore.c - Userspace process restore stub
 *
 * Called by the kernel module (via call_usermodehelper) after receiving
 * a migrated process. Reads serialized state from /run/uck/uck_migrate_state,
 * reconstructs the process, and jumps to the saved instruction pointer.
 *
 * Also provides diagnostic modes:
 *   --test-seccomp <syscall>     Verify seccomp-bpf blocks dangerous syscalls
 *   --validate-only [state_file] Validate serialized migration state file
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <signal.h>
#include <ucontext.h>
#include <errno.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <stdint.h>
#include <limits.h>

#include "uck.h"

static struct uck_proc_state_hdr state_hdr;

/* Seccomp-bpf filter for restored processes */
static int uck_apply_seccomp_filter(void)
{
	struct sock_filter filter[] = {
		/* Load syscall number */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
#ifdef __NR_ptrace
		/* Block ptrace */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_mount
		/* Block mount */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mount, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_reboot
		/* Block reboot */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_reboot, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_kexec_load
		/* Block kexec_load */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kexec_load, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_init_module
		/* Block init_module */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_init_module, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
		/* Allow all other syscalls */
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = sizeof(filter) / sizeof(filter[0]),
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
		return -1;
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0)
		return -1;
	return 0;
}

static int test_seccomp_syscall(const char *name)
{
	long rc = -1;

	if (uck_apply_seccomp_filter() < 0) {
		perror("uck_restore: seccomp install failed");
		return 1;
	}

	errno = 0;
	if (strcmp(name, "ptrace") == 0) {
#ifdef __NR_ptrace
		rc = syscall(__NR_ptrace, 0, 0, 0, 0);
#endif
	} else if (strcmp(name, "mount") == 0) {
#ifdef __NR_mount
		rc = syscall(__NR_mount, "none", "/tmp", "tmpfs", 0, NULL);
#endif
	} else if (strcmp(name, "reboot") == 0) {
#ifdef __NR_reboot
		rc = syscall(__NR_reboot, 0, 0, 0, NULL);
#endif
	} else if (strcmp(name, "kexec_load") == 0) {
#ifdef __NR_kexec_load
		rc = syscall(__NR_kexec_load, 0, 0, NULL, 0);
#endif
	} else if (strcmp(name, "init_module") == 0) {
#ifdef __NR_init_module
		rc = syscall(__NR_init_module, NULL, 0, "");
#endif
	} else {
		fprintf(stderr, "uck_restore: unknown syscall '%s'\n", name);
		return 2;
	}

	if (rc < 0 && errno == EPERM) {
		printf("uck_restore: seccomp blocked %s (EPERM)\n", name);
		return 0;
	}

	fprintf(stderr,
		"uck_restore: seccomp did NOT block %s (rc=%ld errno=%d)\n",
		name, rc, errno);
	return 1;
}

/* Restore saved registers and jump using setcontext */
static void restore_and_jump(void)
{
	ucontext_t uc;
	mcontext_t *mc;

	getcontext(&uc);

	/* Populate the machine context from our saved state */
	mc = &uc.uc_mcontext;
#ifdef REG_RIP
	mc->gregs[REG_RIP] = (greg_t)state_hdr.ip;
	mc->gregs[REG_RSP] = (greg_t)state_hdr.sp;
	mc->gregs[REG_EFL] = (greg_t)state_hdr.flags;
	mc->gregs[REG_RAX] = (greg_t)state_hdr.ax;
	mc->gregs[REG_RBX] = (greg_t)state_hdr.bx;
	mc->gregs[REG_RCX] = (greg_t)state_hdr.cx;
	mc->gregs[REG_RDX] = (greg_t)state_hdr.dx;
	mc->gregs[REG_RSI] = (greg_t)state_hdr.si;
	mc->gregs[REG_RDI] = (greg_t)state_hdr.di;
	mc->gregs[REG_RBP] = (greg_t)state_hdr.bp;
	mc->gregs[REG_R8]  = (greg_t)state_hdr.r8;
	mc->gregs[REG_R9]  = (greg_t)state_hdr.r9;
	mc->gregs[REG_R10] = (greg_t)state_hdr.r10;
	mc->gregs[REG_R11] = (greg_t)state_hdr.r11;
	mc->gregs[REG_R12] = (greg_t)state_hdr.r12;
	mc->gregs[REG_R13] = (greg_t)state_hdr.r13;
	mc->gregs[REG_R14] = (greg_t)state_hdr.r14;
	mc->gregs[REG_R15] = (greg_t)state_hdr.r15;
#else
	(void)mc;
#endif

	setcontext(&uc);
	/* Should not return */
	_exit(99);
}

static int read_exact(int fd, void *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = read(fd, (char *)buf + off, len - off);
		if (n <= 0)
			return -1;
		off += (size_t)n;
	}
	return 0;
}

int main(int argc, char *argv[])
{
	const char *state_path = "/run/uck/uck_migrate_state";
	int validate_only = 0;
	int fd, i;
	struct uck_vma_desc *vmas = NULL;
	struct uck_fd_desc *fds = NULL;
	struct uck_thread_state *threads = NULL;
	size_t vma_size = 0, fd_size = 0, tsize = 0;
	int nr_pages = 0;

	if (argc >= 3 && strcmp(argv[1], "--test-seccomp") == 0)
		return test_seccomp_syscall(argv[2]);

	if (argc >= 2 && strcmp(argv[1], "--validate-only") == 0) {
		validate_only = 1;
		if (argc >= 3)
			state_path = argv[2];
	}

	fd = open(state_path, O_RDONLY);
	if (fd < 0) {
		perror("uck_restore: open state file");
		return 1;
	}

	/* Read header */
	if (read_exact(fd, &state_hdr, sizeof(state_hdr)) < 0) {
		fprintf(stderr, "uck_restore: short read on header\n");
		close(fd);
		return 1;
	}

	fprintf(stderr, "uck_restore: restoring pid %u from node %u "
		"(%llu VMAs, %u FDs, %u threads)\n",
		state_hdr.pid, state_hdr.src_node,
		(unsigned long long)state_hdr.nr_vmas,
		state_hdr.nr_fds, state_hdr.nr_threads);

	/* Read VMA descriptors. nr_vmas is a peer-controlled __u64:
	 * check the multiply before it wraps size_t, and bound the
	 * later iteration by the count actually read, not by a
	 * truncated (int) cast. */
	if (state_hdr.nr_vmas > 0) {
		if (state_hdr.nr_vmas >
		    SIZE_MAX / sizeof(struct uck_vma_desc)) {
			fprintf(stderr, "uck_restore: nr_vmas too large\n");
			close(fd);
			return 1;
		}
		vma_size = (size_t)state_hdr.nr_vmas *
			   sizeof(struct uck_vma_desc);
		vmas = malloc(vma_size);
		if (!vmas || read_exact(fd, vmas, vma_size) < 0) {
			fprintf(stderr, "uck_restore: short read on VMAs\n");
			free(vmas);
			close(fd);
			return 1;
		}
	}

	/* Read FD descriptors */
	if (state_hdr.nr_fds > 0) {
		if (state_hdr.nr_fds >
		    SIZE_MAX / sizeof(struct uck_fd_desc)) {
			fprintf(stderr, "uck_restore: nr_fds too large\n");
			free(vmas);
			close(fd);
			return 1;
		}
		fd_size = (size_t)state_hdr.nr_fds * sizeof(struct uck_fd_desc);
		fds = malloc(fd_size);
		if (!fds || read_exact(fd, fds, fd_size) < 0) {
			fprintf(stderr, "uck_restore: short read on FDs\n");
			free(fds);
			free(vmas);
			close(fd);
			return 1;
		}
	}

	/* Read per-thread register descriptors */
	if (state_hdr.nr_threads > 0) {
		if (state_hdr.nr_threads >
		    SIZE_MAX / sizeof(struct uck_thread_state)) {
			fprintf(stderr, "uck_restore: nr_threads too large\n");
			free(fds);
			free(vmas);
			close(fd);
			return 1;
		}
		tsize = (size_t)state_hdr.nr_threads *
			sizeof(struct uck_thread_state);
		threads = malloc(tsize);
		if (!threads || read_exact(fd, threads, tsize) < 0) {
			fprintf(stderr, "uck_restore: short read on threads\n");
			free(threads);
			free(fds);
			free(vmas);
			close(fd);
			return 1;
		}
	}

	/* Read page count */
	if (read_exact(fd, &nr_pages, sizeof(nr_pages)) < 0)
		nr_pages = 0;

	if (validate_only) {
		for (i = 0; i < nr_pages; i++) {
			unsigned long addr;
			char page_data[4096];

			if (read_exact(fd, &addr, sizeof(addr)) < 0 ||
			    read_exact(fd, page_data, sizeof(page_data)) < 0) {
				fprintf(stderr,
					"uck_restore: short read on page %d\n",
					i);
				free(threads);
				free(fds);
				free(vmas);
				close(fd);
				return 1;
			}
		}
		close(fd);
		unlink(state_path);
		printf("uck_restore: validated pid %u (%llu VMAs, %u FDs, "
		       "%u threads, %d pages)\n",
		       state_hdr.pid, (unsigned long long)state_hdr.nr_vmas,
		       state_hdr.nr_fds, state_hdr.nr_threads, nr_pages);
		free(threads);
		free(fds);
		free(vmas);
		return 0;
	}

	/* Restore VMAs. Iterate only over VMAs actually read: the
	 * header count is __u64 and an (int) cast would wrap. */
	for (i = 0; (size_t)i < vma_size / sizeof(*vmas); i++) {
		struct uck_vma_desc *v = &vmas[i];
		int prot = 0;
		size_t len;

		/* end < start wraps size_t; mmap would reject it, but
		 * reject it explicitly rather than relying on that. */
		if (v->end <= v->start || v->start >= 0x7ffffffffffff000ULL)
			continue;
		len = (size_t)(v->end - v->start);

		if (v->flags & 0x1) prot |= PROT_READ;  /* VM_READ */
		if (v->flags & 0x2) prot |= PROT_WRITE; /* VM_WRITE */
		if (v->flags & 0x4) prot |= PROT_EXEC;  /* VM_EXEC */

		if (!v->is_anon) {
			/* Map non-overlapping file-backed VMAs safely */
			if (v->path[0] != '/' ||
			    strncmp(v->path, "/dev/", 5) == 0 ||
			    strncmp(v->path, "/proc/", 6) == 0)
				continue;
#ifdef MAP_FIXED_NOREPLACE
			int ffd = open(v->path, O_RDONLY);
			if (ffd >= 0) {
				/* pgoff * 4096 must fit a signed off_t. */
				if (v->pgoff <= (uint64_t)INT64_MAX / 4096ULL)
					mmap((void *)v->start, len, prot,
					     MAP_PRIVATE | MAP_FIXED_NOREPLACE,
					     ffd, (off_t)(v->pgoff * 4096ULL));
				close(ffd);
			}
#endif
			continue;
		}

		{
			void *p = mmap((void *)v->start, len, prot,
				       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
				       -1, 0);
			if (p == MAP_FAILED) {
				fprintf(stderr,
					"uck_restore: mmap %lx-%lx failed: %s\n",
					(unsigned long)v->start,
					(unsigned long)v->end,
					strerror(errno));
			}
		}
	}

	/* Read and place pages. Each address comes from the
	 * (peer-controlled) state file, so it must be page-aligned,
	 * non-wrapping, and contained in a VMA restored above --
	 * otherwise this is an arbitrary 4 KiB write into the
	 * restore process. */
	for (i = 0; i < nr_pages; i++) {
		unsigned long addr;
		char page_data[4096];
		size_t j;
		int in_vma = 0;

		if (read_exact(fd, &addr, sizeof(addr)) < 0 ||
		    read_exact(fd, page_data, sizeof(page_data)) < 0)
			break;

		if ((addr & 4095UL) == 0 &&
		    addr <= ULONG_MAX - 4096UL) {
			for (j = 0; j < vma_size / sizeof(*vmas); j++) {
				struct uck_vma_desc *v = &vmas[j];

				if (v->flags & 0x2 && /* VM_WRITE */
				    addr >= v->start &&
				    addr + 4096UL <= v->end) {
					in_vma = 1;
					break;
				}
			}
		}
		if (!in_vma) {
			fprintf(stderr,
				"uck_restore: skipping page at %lx: not in a writable restored VMA\n",
				addr);
			continue;
		}

		/* Copy page data to the mapped address */
		memcpy((void *)addr, page_data, 4096);
	}

	close(fd);

	/* Restore file descriptors */
	for (i = 0; (size_t)i < fd_size / sizeof(*fds); i++) {
		struct uck_fd_desc *f = &fds[i];
		int newfd;

		if (f->path[0] == '\0')
			continue;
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

	free(threads);
	free(vmas);
	free(fds);

	fprintf(stderr, "uck_restore: jumping to IP=%llx SP=%llx\n",
		(unsigned long long)state_hdr.ip,
		(unsigned long long)state_hdr.sp);

	/* Remove the state file */
	unlink(state_path);

	if (state_hdr.ip == 0) {
		fprintf(stderr, "uck_restore: synthetic test checkpoint (ip=0) — exiting cleanly\n");
		return 0;
	}

	/* Apply seccomp-bpf filter to restrict dangerous syscalls */
	uck_apply_seccomp_filter();

	/* Jump to the restored process */
	restore_and_jump();

	/* Should not reach here */
	return 1;
}
