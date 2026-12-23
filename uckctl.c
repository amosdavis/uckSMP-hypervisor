// SPDX-License-Identifier: GPL-2.0
/*
 * uckctl.c - UCK Cluster control tool
 *
 * Usage:
 *   uckctl status       Show cluster status (nodes, CPUs, memory)
 *   uckctl migrate PID NODE   Migrate process PID to NODE
 *   uckctl nodes        Show per-node details
 *   uckctl stats        Show pages/latency/errors/migrations counters
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/ioctl.h>

#include "uck.h"

/*
 * Version string.  A VERSION file at the repo root is the single source of
 * truth; the build passes it in as -DUCK_VERSION="X.Y.Z".  Fall back so the
 * tool still compiles and links when the macro is not defined.
 */
#ifndef UCK_VERSION
#define UCK_VERSION "unknown"
#endif

static int open_uck(void)
{
	int fd = open("/dev/uck", O_RDWR);
	if (fd < 0) {
		perror("open /dev/uck");
		fprintf(stderr, "Is the uck kernel module loaded?\n");
	}
	return fd;
}

static int cmd_status(void)
{
	int fd;
	struct uck_cluster_info info;

	fd = open_uck();
	if (fd < 0)
		return 1;

	if (ioctl(fd, UCK_IOC_GET_CLUSTER, &info) < 0) {
		perror("ioctl UCK_IOC_GET_CLUSTER");
		close(fd);
		return 1;
	}

	printf("UCK Cluster Status\n");
	printf("==================\n");
	printf("Active Nodes:    %u\n", info.num_nodes);
	printf("Total CPUs:      %u\n", info.total_cpus);
	printf("Total Memory:    %llu MB\n",
	       (unsigned long long)info.total_mem / (1024 * 1024));
	printf("Free Memory:     %llu MB\n",
	       (unsigned long long)info.total_free_mem / (1024 * 1024));
	printf("Running Tasks:   %u\n", info.total_running);
	printf("\nPer-node details: cat /proc/uck/nodes\n");

	close(fd);
	return 0;
}

static int cmd_migrate(int argc, char *argv[])
{
	int fd;
	struct uck_migrate_req req;

	if (argc < 4) {
		fprintf(stderr, "Usage: uckctl migrate <pid> <dest_node>\n");
		return 1;
	}

	req.pid = (uint32_t)strtol(argv[2], NULL, 10);
	req.dest_node = (uint32_t)strtol(argv[3], NULL, 10);

	/* strtol() keeps negatives distinct; a negative value cast to
	 * __u32 would wrap to a huge pid/node. */
	if (req.pid == 0 || req.dest_node == 0 ||
	    strtol(argv[2], NULL, 10) < 0 || strtol(argv[3], NULL, 10) < 0) {
		fprintf(stderr, "Invalid PID or node ID\n");
		return 1;
	}

	fd = open_uck();
	if (fd < 0)
		return 1;

	printf("Migrating PID %u to node %u...\n", req.pid, req.dest_node);

	if (ioctl(fd, UCK_IOC_MIGRATE_PROC, &req) < 0) {
		perror("ioctl UCK_IOC_MIGRATE_PROC");
		close(fd);
		return 1;
	}

	printf("Migration initiated successfully.\n");
	close(fd);
	return 0;
}

static int cmd_drain(int argc, char *argv[])
{
	int fd;
	struct uck_node_info info;

	if (argc < 3) {
		fprintf(stderr, "Usage: uckctl drain <node_id>\n");
		return 1;
	}

	memset(&info, 0, sizeof(info));
	info.node_id = (uint32_t)strtol(argv[2], NULL, 10);
	if (strtol(argv[2], NULL, 10) < 0) {
		fprintf(stderr, "Invalid node ID\n");
		return 1;
	}

	fd = open_uck();
	if (fd < 0)
		return 1;

	if (ioctl(fd, UCK_IOC_NODE_DRAIN, &info) < 0) {
		perror("ioctl UCK_IOC_NODE_DRAIN");
		close(fd);
		return 1;
	}

	printf("Node %u drained successfully.\n", info.node_id);
	close(fd);
	return 0;
}

/*
 * Dump one /proc/uck/<name> file verbatim.  Shared by every subcommand that
 * is a thin passthrough, so a missing/empty entry gives the same error text
 * whichever one is used.
 */
static int cat_proc(const char *name)
{
	char path[128];
	FILE *f;
	char buf[1024];

	snprintf(path, sizeof(path), "/proc/uck/%s", name);
	f = fopen(path, "r");
	if (!f) {
		perror(path);
		fprintf(stderr, "Is the uck kernel module loaded?\n");
		return 1;
	}

	while (fgets(buf, sizeof(buf), f))
		fputs(buf, stdout);

	fclose(f);
	return 0;
}

static int cmd_nodes(void)
{
	return cat_proc("nodes");
}

static int cmd_jobs(void)
{
	return cat_proc("jobs");
}

/*
 * uckctl stats - the four operational /proc/uck views in one screen.
 *
 * The module exports 13 entries under /proc/uck but only nodes and jobs were
 * reachable from the CLI; pages/latency/errors/migrations are what an
 * operator actually watches, so they get a dedicated subcommand instead of a
 * generic passthrough.  Each section is read independently and a missing one
 * is reported rather than aborting the rest.
 */
static int cmd_stats(int argc, char *argv[])
{
	const char *entries[] = { "pages", "latency", "errors", "migrations" };
	size_t i;
	int rc = 0;

	if (argc > 2) {
		for (i = 2; i < (size_t)argc; i++) {
			int r = cat_proc(argv[i]);
			if (r)
				rc = r;
		}
		return rc;
	}

	for (i = 0; i < sizeof(entries) / sizeof(entries[0]); i++) {
		int r = cat_proc(entries[i]);
		if (i + 1 < sizeof(entries) / sizeof(entries[0]))
			putchar('\n');
		if (r)
			rc = r;
	}
	return rc;
}

static int cmd_exec(int argc, char *argv[])
{
	int fd;
	struct uck_remote_exec_req req;
	int i;

	if (argc < 3) {
		fprintf(stderr, "Usage: uckctl exec <command...>\n");
		return 1;
	}

	memset(&req, 0, sizeof(req));
	req.dest_node = 0;  /* auto-select */

	/* Concatenate remaining args into command */
	for (i = 2; i < argc; i++) {
		if (i > 2)
			strncat(req.command, " ",
				sizeof(req.command) - strlen(req.command) - 1);
		strncat(req.command, argv[i],
			sizeof(req.command) - strlen(req.command) - 1);
	}

	fd = open_uck();
	if (fd < 0)
		return 1;

	if (ioctl(fd, UCK_IOC_REMOTE_EXEC, &req) < 0) {
		perror("ioctl UCK_IOC_REMOTE_EXEC");
		close(fd);
		return 1;
	}

	printf("Job %u submitted to cluster.\n", req.dest_node);
	close(fd);
	return 0;
}

static void usage(void)
{
	fprintf(stderr,
		"Usage: uckctl <command> [args]\n"
		"\n"
		"Commands:\n"
		"  status                Show cluster summary\n"
		"  nodes                 Show per-node details\n"
		"  jobs                  Show cluster jobs\n"
		"  stats [entry...]      Page/error/migration counters\n"
		"                        (entries: pages latency errors\n"
		"                         migrations config; default all)\n"
		"  exec <command...>     Execute command on cluster\n"
		"  migrate <pid> <node>  Migrate process to node\n"
		"  drain <node_id>       Drain a node (migrate pages/jobs off it)\n"
		"  version               Print version\n"
		"\n"
		"Any other /proc/uck entry is readable with:\n"
		"  uckctl stats <name>   e.g. uckctl stats config cpuinfo\n");
}

int main(int argc, char *argv[])
{
	if (argc < 2) {
		usage();
		return 1;
	}

	if (strcmp(argv[1], "status") == 0)
		return cmd_status();
	else if (strcmp(argv[1], "nodes") == 0)
		return cmd_nodes();
	else if (strcmp(argv[1], "jobs") == 0)
		return cmd_jobs();
	else if (strcmp(argv[1], "stats") == 0)
		return cmd_stats(argc, argv);
	else if (strcmp(argv[1], "exec") == 0)
		return cmd_exec(argc, argv);
	else if (strcmp(argv[1], "migrate") == 0)
		return cmd_migrate(argc, argv);
	else if (strcmp(argv[1], "drain") == 0)
		return cmd_drain(argc, argv);
	else if (strcmp(argv[1], "version") == 0 ||
		 strcmp(argv[1], "--version") == 0 ||
		 strcmp(argv[1], "-v") == 0) {
		printf("uckctl %s (UCK %s, protocol v%d)\n",
		       UCK_VERSION, UCK_VERSION, UCK_PROTOCOL_VERSION);
		return 0;
	} else {
		fprintf(stderr, "Unknown command: %s\n", argv[1]);
		usage();
		return 1;
	}
}
