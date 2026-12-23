// SPDX-License-Identifier: GPL-2.0
/*
 * uckd.c - UCK userspace daemon
 *
 * Configures the kernel module via ioctls:
 *   1. Sets local node identity
 *   2. Registers remote nodes
 *   3. Creates/joins shared memory regions
 *
 * Usage:
 *   uckd --node-id 1 --ip 10.4.4.100 --port 9999 \
 *        --remote 2:10.4.4.101:9999 \
 *        --create-region 1:67108864
 *
 *   uckd --node-id 2 --ip 10.4.4.101 --port 9999 \
 *        --remote 1:10.4.4.100:9999 \
 *        --join-region 1:67108864:1
 *
 * Config file (/etc/uckd.conf or --config PATH):
 *   [node]      id=1 ip=10.4.4.100 port=9999
 *   [remotes]   2=10.4.4.101:9999
 *   [regions]   create=1:67108864
 *               join=1:67108864:1
 *
 * Command-line arguments override config file values.
 * With no remote nodes configured, uckd runs in single-node mode.
 *
 * Under systemd the unit passes -f/--foreground so journald owns stdout
 * (see packaging/systemd/uckd.service) and SIGTERM/SIGINT produce a
 * graceful UCK_IOC_NODE_LEAVE instead of a default-kill.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <getopt.h>
#include <sys/stat.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>

#include "uck.h"

/*
 * Version string.  A VERSION file at the repo root is the single source of
 * truth; the build passes it in as -DUCK_VERSION="X.Y.Z".  Fall back so the
 * tool still compiles and links when the macro is not defined.
 */
#ifndef UCK_VERSION
#define UCK_VERSION "unknown"
#endif

static volatile sig_atomic_t uckd_stopping = 0;

/* Open /dev/uck so the signal handlers can always reach it. */
static int uckd_fd = -1;

/*
 * Same pattern as uck_execd.c (sighandler) and uck_netd.c: flip a
 * sig_atomic_t flag and let the main loop observe it.  The flag only, so
 * the handler stays async-signal-safe.
 */
static void sighandler(int sig)
{
	(void)sig;
	uckd_stopping = 1;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  --node-id N          Local node ID\n"
		"  --ip ADDR            Local IP address\n"
		"  --port PORT          Local UCK port (default 9999)\n"
		"  --remote ID:IP:PORT  Add a remote node (repeatable)\n"
		"  --create-region ID:SIZE\n"
		"                       Create a shared region (owner=self)\n"
		"  --join-region ID:SIZE:OWNER\n"
		"                       Join a remote region\n"
		"  --daemon             Run in background\n"
		"  --config PATH        Read config from PATH (default /etc/uckd.conf)\n"
		"  -f, --foreground     Stay in the foreground (default under\n"
		"                       systemd; keeps stdout/stderr on the\n"
		"                       journal and installs SIGTERM handling)\n"
		"  -v, --version        Print version and exit\n"
		"  -h, --help           This message\n",
		prog);
}

static int parse_remote(const char *s, struct uck_node_info *info)
{
	char ip_str[64];
	int port;
	if (sscanf(s, "%u:%63[^:]:%d", &info->node_id, ip_str, &port) != 3)
		return -1;
	/* No range check here truncated the __u16 port (e.g. -1
	 * became 65535, 70000 became 4464). */
	if (port < 1 || port > 65535)
		return -1;
	info->ip_addr = inet_addr(ip_str);
	info->port = (uint16_t)port;
	info->flags = 0;
	return 0;
}

static char *trim(char *s)
{
	char *end;
	while (*s && (*s == ' ' || *s == '\t')) s++;
	if (*s == '\0')
		return s;  /* empty: s + strlen(s) - 1 would point before s */
	end = s + strlen(s) - 1;
	while (end > s && (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r'))
		*end-- = '\0';
	return s;
}

/*
 * Parse a simple INI-style config file. A missing file is not fatal.
 * This fills in defaults; command-line arguments parsed afterwards override
 * scalar values and append to the remote/region lists.
 */
struct uck_region_cfg {
	struct uck_region_info info;
	int is_create; /* 1=create, 0=join */
};

static int parse_config(const char *path,
                        int *node_id, char **ip_str, int *port,
                        struct uck_node_info *remotes, int *num_remotes,
                        struct uck_region_cfg *regions,
                        int *num_regions)
{
	FILE *f = fopen(path, "r");
	if (!f) {
		if (errno != ENOENT)
			perror("uckd: failed to open config file");
		return 0;
	}

	char line[256];
	char section[64] = "";

	while (fgets(line, sizeof(line), f)) {
		char *p = trim(line);
		if (*p == '\0' || *p == '#' || *p == ';')
			continue;

		if (*p == '[') {
			char *close = strchr(p, ']');
			if (close) {
				*close = '\0';
				strncpy(section, p + 1, sizeof(section) - 1);
				section[sizeof(section) - 1] = '\0';
			}
			continue;
		}

		char *eq = strchr(p, '=');
		if (!eq)
			continue;
		*eq = '\0';
		char *key = trim(p);
		char *val = trim(eq + 1);
		if (*key == '\0' || *val == '\0')
			continue;

		if (strcmp(section, "node") == 0) {
			if (strcmp(key, "id") == 0)
				*node_id = atoi(val);
			else if (strcmp(key, "ip") == 0) {
				free(*ip_str);
				*ip_str = strdup(val);
			} else if (strcmp(key, "port") == 0)
				*port = atoi(val);
		} else if (strcmp(section, "remotes") == 0) {
			if (*num_remotes >= UCK_MAX_NODES) {
				fprintf(stderr, "uckd: too many remotes in config\n");
				continue;
			}
			if (parse_remote(val, &remotes[*num_remotes]) == 0)
				(*num_remotes)++;
			else
				fprintf(stderr, "uckd: bad remote in config: %s\n", val);
		} else if (strcmp(section, "regions") == 0) {
			if (*num_regions >= UCK_MAX_REGIONS) {
				fprintf(stderr, "uckd: too many regions in config\n");
				continue;
			}
			if (strcmp(key, "create") == 0) {
				unsigned long long rid, sz;
				if (sscanf(val, "%llu:%llu", &rid, &sz) == 2) {
					regions[*num_regions].info.region_id = rid;
					regions[*num_regions].info.size = sz;
					regions[*num_regions].info.owner_node = (unsigned int)*node_id;
					regions[*num_regions].is_create = 1;
					(*num_regions)++;
				} else
					fprintf(stderr, "uckd: bad create region in config: %s\n", val);
			} else if (strcmp(key, "join") == 0) {
				unsigned long long rid, sz;
				unsigned int owner;
				if (sscanf(val, "%llu:%llu:%u", &rid, &sz, &owner) == 3) {
					regions[*num_regions].info.region_id = rid;
					regions[*num_regions].info.size = sz;
					regions[*num_regions].info.owner_node = owner;
					regions[*num_regions].is_create = 0;
					(*num_regions)++;
				} else
					fprintf(stderr, "uckd: bad join region in config: %s\n", val);
			}
		}
	}

	fclose(f);
	return 0;
}

int main(int argc, char *argv[])
{
	int ret;
	int node_id = -1;
	char *ip_str = NULL;
	int port = 9999;
	int daemon_mode = 0;
	char *config_path = NULL;

	struct uck_node_info remotes[UCK_MAX_NODES];
	int num_remotes = 0;

	struct uck_region_cfg regions[UCK_MAX_REGIONS];
	int num_regions = 0;

	/* Locate --config first so config defaults load before CLI overrides. */
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
			config_path = argv[i + 1];
			break;
		}
		if (strncmp(argv[i], "--config=", 9) == 0) {
			config_path = argv[i] + 9;
			break;
		}
	}

	/* Load config file defaults (/etc/uckd.conf unless --config given). */
	parse_config(config_path ? config_path : "/etc/uckd.conf",
		     &node_id, &ip_str, &port,
		     remotes, &num_remotes, regions, &num_regions);

	static struct option long_opts[] = {
		{"node-id",       required_argument, 0, 'n'},
		{"ip",            required_argument, 0, 'i'},
		{"port",          required_argument, 0, 'p'},
		{"remote",        required_argument, 0, 'r'},
		{"create-region", required_argument, 0, 'c'},
		{"join-region",   required_argument, 0, 'j'},
		{"daemon",        no_argument,       0, 'd'},
		{"config",        required_argument, 0, 'C'},
		{"foreground",    no_argument,       0, 'f'},
		{"version",       no_argument,       0, 'v'},
		{"help",          no_argument,       0, 'h'},
		{0, 0, 0, 0}
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "n:i:p:r:c:j:dfvhC:",
				  long_opts, NULL)) != -1) {
		switch (opt) {
		case 'n':
			node_id = atoi(optarg);
			break;
		case 'i':
			free(ip_str);
			ip_str = optarg;
			break;
		case 'p':
			port = atoi(optarg);
			break;
		case 'r':
			if (num_remotes >= UCK_MAX_NODES) {
				fprintf(stderr, "Too many remotes\n");
				return 1;
			}
			if (parse_remote(optarg, &remotes[num_remotes]) < 0) {
				fprintf(stderr, "Bad remote: %s\n", optarg);
				return 1;
			}
			num_remotes++;
			break;
		case 'c': {
			unsigned long long rid, sz;
			if (sscanf(optarg, "%llu:%llu", &rid, &sz) != 2) {
				fprintf(stderr, "Bad region: %s\n", optarg);
				return 1;
			}
			if (num_regions >= UCK_MAX_REGIONS) {
				fprintf(stderr, "Too many regions\n");
				return 1;
			}
			regions[num_regions].info.region_id = rid;
			regions[num_regions].info.size = sz;
			regions[num_regions].info.owner_node = node_id;
			regions[num_regions].is_create = 1;
			num_regions++;
			break;
		}
		case 'j': {
			unsigned long long rid, sz;
			unsigned int owner;
			if (sscanf(optarg, "%llu:%llu:%u",
				   &rid, &sz, &owner) != 3) {
				fprintf(stderr, "Bad join: %s\n", optarg);
				return 1;
			}
			if (num_regions >= UCK_MAX_REGIONS) {
				fprintf(stderr, "Too many regions\n");
				return 1;
			}
			regions[num_regions].info.region_id = rid;
			regions[num_regions].info.size = sz;
			regions[num_regions].info.owner_node = owner;
			regions[num_regions].is_create = 0;
			num_regions++;
			break;
		}
		case 'd':
			daemon_mode = 1;
			break;
		case 'C':
			/* config file already loaded before CLI overrides */
			break;
		case 'f':
			/*
			 * Foreground: no daemon(2).  This is what
			 * packaging/systemd/uckd.service uses, so
			 * printf() output lands in the journal instead of
			 * being redirected into /dev/null by daemon(0,0).
			 */
			daemon_mode = 0;
			break;
		case 'v':
			printf("uckd %s (UCK %s, protocol v%d)\n",
			       UCK_VERSION, UCK_VERSION, UCK_PROTOCOL_VERSION);
			return 0;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	if (node_id < 0 || !ip_str) {
		fprintf(stderr, "Error: --node-id and --ip are required\n");
		usage(argv[0]);
		return 1;
	}

	/* Configuration validation */
	if (port == 0 || port > 65535) {
		fprintf(stderr, "uckd: invalid port %d\n", port);
		return 1;
	}
	if ((unsigned int)node_id >= UCK_MAX_NODES) {
		fprintf(stderr, "uckd: node_id %d exceeds max %u\n",
			node_id, UCK_MAX_NODES - 1);
		return 1;
	}
	if (num_remotes == 0) {
		fprintf(stderr, "uckd: no remote nodes configured; running in single-node mode\n");
	}

	/* Create /run/uck/ directory for secure state files */
	if (mkdir("/run/uck", 0700) < 0 && errno != EEXIST) {
		perror("uckd: failed to create /run/uck");
		return 1;
	}

	/*
	 * Install the handlers before anything can block, so a SIGTERM that
	 * arrives while we are still issuing ioctls is not lost.
	 */
	signal(SIGINT, sighandler);
	signal(SIGTERM, sighandler);

	uckd_fd = open("/dev/uck", O_RDWR);
	if (uckd_fd < 0) {
		perror("open /dev/uck");
		fprintf(stderr, "Is the uck kernel module loaded?\n");
		return 1;
	}

	/* 1. Set local node */
	{
		struct uck_node_info local;
		memset(&local, 0, sizeof(local));
		local.node_id = node_id;
		local.ip_addr = inet_addr(ip_str);
		local.port = port;
		ret = ioctl(uckd_fd, UCK_IOC_SET_NODE, &local);
		if (ret < 0) {
			perror("ioctl UCK_IOC_SET_NODE");
			close(uckd_fd);
			return 1;
		}
		printf("uckd: local node set (id=%d ip=%s port=%d)\n",
		       node_id, ip_str, port);
	}

	/* 2. Add remote nodes */
	for (int i = 0; i < num_remotes; i++) {
		ret = ioctl(uckd_fd, UCK_IOC_ADD_NODE, &remotes[i]);
		if (ret < 0) {
			perror("ioctl UCK_IOC_ADD_NODE");
			close(uckd_fd);
			return 1;
		}
		printf("uckd: added remote node %u\n", remotes[i].node_id);
	}

	/* 3. Create/join regions */
	for (int i = 0; i < num_regions; i++) {
		if (regions[i].is_create) {
			/* Owner is self for created regions */
			regions[i].info.owner_node = node_id;
			ret = ioctl(uckd_fd, UCK_IOC_CREATE_REGION,
				    &regions[i].info);
			if (ret < 0) {
				perror("ioctl UCK_IOC_CREATE_REGION");
				close(uckd_fd);
				return 1;
			}
			printf("uckd: created region %llu (%llu bytes)\n",
			       (unsigned long long)regions[i].info.region_id,
			       (unsigned long long)regions[i].info.size);
		} else {
			ret = ioctl(uckd_fd, UCK_IOC_JOIN_REGION,
				    &regions[i].info);
			if (ret < 0) {
				perror("ioctl UCK_IOC_JOIN_REGION");
				close(uckd_fd);
				return 1;
			}
			printf("uckd: joined region %llu (owner=%u)\n",
			       (unsigned long long)regions[i].info.region_id,
			       regions[i].info.owner_node);
		}
	}

	printf("uckd: configuration complete\n");
	fflush(stdout);

	/*
	 * Detach after configuration, so the module has been set up before
	 * we lose the terminal.  In foreground mode this is skipped and all
	 * output stays on the inherited stdout/stderr.
	 */
	if (daemon_mode) {
		printf("uckd: running in background (fd kept open)\n");
		fflush(stdout);
		if (daemon(0, 0) < 0) {
			perror("daemon");
			close(uckd_fd);
			return 1;
		}
	}

	/*
	 * Keep the /dev/uck descriptor open for the lifetime of the process:
	 * it is what makes the configured node identity observable, and it
	 * is what gives us something to release on shutdown.  Block in
	 * sigsuspend() rather than pause(): the SIGTERM/SIGINT handler
	 * clears the mask afterwards, so the first signal breaks out and
	 * a second one still kills us if graceful leave wedges.
	 */
	while (!uckd_stopping) {
		sigset_t block_all;

		sigfillset(&block_all);
		sigprocmask(SIG_SETMASK, &block_all, NULL);
		sigsuspend(&block_all);
	}

	printf("uckd: shutting down\n");
	fflush(stdout);

	/*
	 * Graceful departure: the kernel evacuates tracked SMP processes to
	 * a live peer, then notifies every peer with UCK_MSG_NODE_LEAVE so
	 * they can invalidate our pages (uck_join.c:uck_node_leave_graceful).
	 * Best effort only - the module may already be gone.
	 */
	ret = ioctl(uckd_fd, UCK_IOC_NODE_LEAVE, NULL);
	if (ret < 0)
		fprintf(stderr,
			"uckd: graceful leave failed: %s\n", strerror(errno));
	else
		printf("uckd: node left the cluster gracefully\n");

	close(uckd_fd);
	return 0;
}
