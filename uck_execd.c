// SPDX-License-Identifier: GPL-2.0
/*
 * uck_execd.c - Userspace job execution daemon
 *
 * Handles remote command execution with proper privilege dropping.
 * Receives job requests from the kernel module via /dev/uck ioctl,
 * drops to the requesting user's UID/GID, and exec's the command.
 *
 * This moves job execution out of the kernel TCB and enables
 * proper privilege separation.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <pwd.h>
#include <grp.h>
#include <signal.h>
#include <syslog.h>

#include "uck.h"

#define UCK_EXECD_MAX_JOBS 64

static volatile int running = 1;
static volatile sig_atomic_t child_exited = 0;
static int uck_fd = -1;

struct uck_job {
	uint32_t job_id;
	uint32_t src_node;
	uid_t    uid;
	gid_t    gid;
	char     command[512];
	char     workdir[256];
	pid_t    pid;
	int      active;
};

static struct uck_job jobs[UCK_EXECD_MAX_JOBS];

static void sighandler(int sig)
{
	(void)sig;
	running = 0;
}

static void sigchld_handler(int sig)
{
	(void)sig;
	child_exited = 1;
}

static void report_job_exit(uint32_t job_id, int status)
{
	int code;

	if (WIFEXITED(status))
		code = WEXITSTATUS(status);
	else if (WIFSIGNALED(status))
		code = 128 + WTERMSIG(status);
	else
		code = -1;

	syslog(LOG_INFO, "uck_execd: job %u exited with status %d",
	       job_id, code);

	/* Report the exit code to the kernel so the job table and any
	 * remote submitter are updated */
	if (uck_fd >= 0) {
		struct uck_execd_req report;

		memset(&report, 0, sizeof(report));
		report.job_id = job_id;
		report.report = 1;
		report.exit_code = code;
		if (ioctl(uck_fd, UCK_IOC_EXECD_POLL, &report) < 0) {
			syslog(LOG_WARNING, "uck_execd: report failed: %s",
			       strerror(errno));
		}
	}
}

static void reap_finished_children(void)
{
	int status;
	pid_t pid;
	int i;

	if (!child_exited)
		return;
	child_exited = 0;

	while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
		for (i = 0; i < UCK_EXECD_MAX_JOBS; i++) {
			if (jobs[i].active && jobs[i].pid == pid) {
				report_job_exit(jobs[i].job_id, status);
				jobs[i].active = 0;
				break;
			}
		}
	}
}

static int drop_privileges(uid_t uid, gid_t gid)
{
	struct passwd *pw;

	if (uid == 0 && gid == 0)
		return 0;  /* Already root, no drop needed */

	if (gid != 0 && setgid(gid) < 0) {
		syslog(LOG_ERR, "uck_execd: setgid(%u) failed: %s",
		       gid, strerror(errno));
		return -1;
	}
	if (uid == 0)
		return 0;
	pw = getpwuid(uid);
	if (pw && pw->pw_name) {
		if (initgroups(pw->pw_name, gid) < 0) {
			syslog(LOG_WARNING,
			       "uck_execd: initgroups(%s) failed: %s",
			       pw->pw_name, strerror(errno));
		}
	} else if (setgroups(1, &gid) < 0) {
		syslog(LOG_WARNING, "uck_execd: setgroups(%u) failed: %s",
		       gid, strerror(errno));
	}
	if (setuid(uid) < 0) {
		syslog(LOG_ERR, "uck_execd: setuid(%u) failed: %s",
		       uid, strerror(errno));
		return -1;
	}
	return 0;
}

static int execute_job(struct uck_job *job, const char *workdir)
{
	pid_t pid;

	pid = fork();
	if (pid < 0) {
		syslog(LOG_ERR, "uck_execd: fork failed: %s",
		       strerror(errno));
		return -1;
	}

	if (pid == 0) {
		/* Child: drop privileges and exec */
		if (drop_privileges(job->uid, job->gid) < 0)
			_exit(126);

		/* Working directory, if requested */
		if (workdir && workdir[0] && chdir(workdir) < 0) {
			syslog(LOG_ERR,
			       "uck_execd: chdir(%s) failed: %s",
			       workdir, strerror(errno));
			_exit(125);
		}

		/* Close all FDs except stdio */
		for (int fd = 3; fd < 1024; fd++)
			close(fd);

		execl("/bin/sh", "sh", "-c", job->command, (char *)NULL);
		syslog(LOG_ERR, "uck_execd: exec failed: %s",
		       strerror(errno));
		_exit(127);
	}

	job->pid    = pid;
	job->active = 1;
	if (workdir)
		snprintf(job->workdir, sizeof(job->workdir), "%s", workdir);
	syslog(LOG_INFO,
	       "uck_execd: started job %u (pid %d) as uid=%u gid=%u: %s",
	       job->job_id, pid, job->uid, job->gid, job->command);
	return 0;
}

int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;

	openlog("uck_execd", LOG_PID | LOG_CONS, LOG_DAEMON);
	signal(SIGINT, sighandler);
	signal(SIGTERM, sighandler);
	signal(SIGCHLD, sigchld_handler);

	syslog(LOG_INFO, "uck_execd: starting execution daemon");

	uck_fd = open("/dev/uck", O_RDWR);
	if (uck_fd < 0) {
		syslog(LOG_ERR, "uck_execd: open /dev/uck: %s",
		       strerror(errno));
		fprintf(stderr,
			"uck_execd: cannot open /dev/uck: %s\n",
			strerror(errno));
		return 1;
	}

	memset(jobs, 0, sizeof(jobs));

	syslog(LOG_INFO,
	       "uck_execd: ready, polling for job requests");

	/*
	 * Main loop: poll the kernel module for pending job requests via
	 * UCK_IOC_EXECD_POLL. Each dequeued request carries job_id, uid,
	 * gid, command, and workdir. The child drops to the requesting
	 * user's credentials before exec, so job execution happens with
	 * proper privilege separation outside the kernel TCB.
	 */
	while (running) {
		struct uck_execd_req req;
		struct uck_job *slot = NULL;
		int i;

		reap_finished_children();

		memset(&req, 0, sizeof(req));
		req.job_id = 0;   /* 0 = dequeue next pending job */
		req.report = 0;

		if (ioctl(uck_fd, UCK_IOC_EXECD_POLL, &req) < 0) {
			if (errno == EINTR) {
				reap_finished_children();
				continue;
			}
			syslog(LOG_ERR, "uck_execd: poll failed: %s",
			       strerror(errno));
			usleep(500000);
			reap_finished_children();
			continue;
		}

		if (req.job_id == 0) {
			/* No pending jobs */
			usleep(100000);  /* 100ms poll interval */
			reap_finished_children();
			continue;
		}

		/* Find a free tracking slot */
		for (i = 0; i < UCK_EXECD_MAX_JOBS; i++) {
			if (!jobs[i].active) {
				slot = &jobs[i];
				break;
			}
		}
		if (!slot) {
			/* Table full: report failure so the job doesn't
			 * hang in RUNNING state forever */
			struct uck_execd_req report;

			memset(&report, 0, sizeof(report));
			report.job_id = req.job_id;
			report.report = 1;
			report.exit_code = -1;
			ioctl(uck_fd, UCK_IOC_EXECD_POLL, &report);
			continue;
		}

		slot->job_id = req.job_id;
		slot->src_node = 0;
		slot->uid = req.uid;
		slot->gid = req.gid;
		slot->active = 1;
		snprintf(slot->command, sizeof(slot->command), "%s",
			 req.command);

		if (execute_job(slot, req.workdir) < 0) {
			struct uck_execd_req report;

			slot->active = 0;
			memset(&report, 0, sizeof(report));
			report.job_id = req.job_id;
			report.report = 1;
			report.exit_code = 127;
			ioctl(uck_fd, UCK_IOC_EXECD_POLL, &report);
		}
	}

	syslog(LOG_INFO, "uck_execd: shutting down");

	/* Wait for active jobs */
	for (int i = 0; i < UCK_EXECD_MAX_JOBS; i++) {
		if (jobs[i].active) {
			int status = 0;

			syslog(LOG_INFO,
			       "uck_execd: waiting for job %u (pid %d)",
			       jobs[i].job_id, jobs[i].pid);
			if (waitpid(jobs[i].pid, &status, 0) > 0)
				report_job_exit(jobs[i].job_id, status);
			jobs[i].active = 0;
		}
	}

	close(uck_fd);
	closelog();
	return 0;
}
