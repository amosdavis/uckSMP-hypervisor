// SPDX-License-Identifier: GPL-2.0
/*
 * uck_heartbeat.c - Node health monitoring and stats exchange
 *
 * Periodically sends local CPU/memory stats to all peers.
 * Receives stats from remote nodes. Detects node failures.
 */

#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/swap.h>
#include <linux/cpumask.h>
#include <linux/sched/loadavg.h>
#include <linux/sched/stat.h>
#include <linux/crypto.h>
#include <crypto/hash.h>
#include <linux/moduleparam.h>

#include "uck_internal.h"

/* Runtime-tunable heartbeat interval in ms */
static unsigned int uck_hb_interval_ms = UCK_HEARTBEAT_INTERVAL_MS;
module_param_named(heartbeat_interval_ms, uck_hb_interval_ms, uint, 0644);
MODULE_PARM_DESC(heartbeat_interval_ms,
		 "Heartbeat interval in milliseconds (default 2000)");

/* Cluster-wide shared secret for heartbeat HMAC (set via module param).
 * Also used for TLS key derivation in uck_net.c (declared extern in
 * uck_internal.h). */
char uck_cluster_secret[64] = "uck-default-secret-change-me";
module_param_string(cluster_secret, uck_cluster_secret,
		    sizeof(uck_cluster_secret), 0600);
MODULE_PARM_DESC(cluster_secret, "Shared secret for heartbeat HMAC and TLS keys");

void uck_compute_hmac(const void *data, size_t len, u8 *out_hmac)
{
	struct crypto_shash *tfm;
	struct shash_desc *desc;
	size_t desc_size;

	tfm = crypto_alloc_shash("hmac(sha256)", 0, 0);
	if (IS_ERR(tfm)) {
		memset(out_hmac, 0, 32);
		return;
	}

	crypto_shash_setkey(tfm, uck_cluster_secret,
			    strlen(uck_cluster_secret));

	desc_size = sizeof(*desc) + crypto_shash_descsize(tfm);
	desc = kzalloc(desc_size, GFP_KERNEL);
	if (!desc) {
		crypto_free_shash(tfm);
		memset(out_hmac, 0, 32);
		return;
	}

	desc->tfm = tfm;
	crypto_shash_digest(desc, data, len, out_hmac);

	kfree(desc);
	crypto_free_shash(tfm);
}

void uck_update_local_stats(void)
{
	struct sysinfo si;

	si_meminfo(&si);

	uck_state.local_stats.node_id = uck_state.local_node.node_id;
	uck_state.local_stats.nr_cpus = num_online_cpus();
	uck_state.local_stats.total_mem = si.totalram * PAGE_SIZE;
	uck_state.local_stats.free_mem =
		(si.freeram + si.bufferram) * PAGE_SIZE;
	uck_state.local_stats.load_avg =
		(unsigned int)(avenrun[0] * 100 / FIXED_1);
	uck_state.local_stats.nr_running = num_online_cpus(); /* approximation */
	uck_state.local_stats.timestamp = jiffies;
}

static int uck_send_heartbeat_to(struct uck_remote_node *node)
{
	struct uck_msg_hdr hdr;
	struct uck_node_stats stats;
	int ret;

	memset(&hdr, 0, sizeof(hdr));
	hdr.type = UCK_MSG_HEARTBEAT;
	hdr.src_node = uck_state.local_node.node_id;
	hdr.payload_len = sizeof(stats);
	hdr.flags = (u32)uck_state.local_cpu_features;
	hdr.epoch = uck_state.cluster_epoch;

	stats = uck_state.local_stats;
	uck_compute_hmac(&stats, offsetof(struct uck_node_stats, hmac),
			 stats.hmac);

	mutex_lock(&node->sock_lock);
	if (!node->connected || !node->sock) {
		node->connected = false;
		if (node->sock) {
			sock_release(node->sock);
			node->sock = NULL;
		}
		ret = uck_net_connect_node(node);
		if (ret < 0) {
			mutex_unlock(&node->sock_lock);
			return ret;
		}
	}

	ret = uck_net_send_msg(node->sock, &hdr, &stats, sizeof(stats));
	if (ret < 0) {
		node->connected = false;
		if (node->sock) {
			sock_release(node->sock);
			node->sock = NULL;
		}
	}
	mutex_unlock(&node->sock_lock);

	return ret;
}

static int uck_heartbeat_thread(void *data)
{
	int i;

	pr_info("uck: heartbeat thread started\n");

	while (!kthread_should_stop() && uck_state.net_running) {
		unsigned int interval = READ_ONCE(uck_hb_interval_ms);
		if (interval < 100)
			interval = 100;
		uck_state.heartbeat_interval_ms = interval;

		uck_update_local_stats();
		uck_quorum_check();
		uck_cgroup_update_local();
		uck_futex_sweep_timeouts();

		for (i = 0; i < uck_state.num_nodes; i++) {
			struct uck_remote_node *node = &uck_state.nodes[i];
			uck_send_heartbeat_to(node);

			/* Also send cgroup stats */
			{
				struct uck_msg_hdr chdr;
				memset(&chdr, 0, sizeof(chdr));
				chdr.type = UCK_MSG_CGROUP_STATS;
				chdr.src_node = uck_state.local_node.node_id;
				chdr.payload_len = sizeof(struct uck_cgroup_stats);
				chdr.epoch = uck_state.cluster_epoch;
				uck_net_send_msg_to_node(node->info.node_id,
							 &chdr,
							 &uck_state.local_cgroup_stats,
							 sizeof(uck_state.local_cgroup_stats));
			}

			/* Adaptive heartbeat failure detection.
			 * A node is considered alive only if we have actually
			 * received a heartbeat from it (last_heartbeat_received
			 * is set). Missing our own transmit is not a failure;
			 * missing their inbound heartbeats is.
			 */
			if (node->alive &&
			    node->last_heartbeat_received &&
			    time_after(jiffies,
				       node->last_heartbeat_received +
				       msecs_to_jiffies(interval))) {
				node->missed_heartbeats++;
				if (node->missed_heartbeats == 1) {
					/* First miss: mark suspect */
					node->suspect = true;
					uck_subsys_notify_all(
						UCK_EVENT_NODE_SUSPECT, node);
					pr_info("uck: node %u suspect "
						"(1 missed heartbeat)\n",
						node->info.node_id);
				} else if (node->missed_heartbeats >= 3) {
					/* Three consecutive: mark dead */
					pr_warn("uck: node %u declared dead "
						"(%u missed heartbeats)\n",
						node->info.node_id,
						node->missed_heartbeats);
					node->alive = false;
					node->suspect = false;
					uck_epoch_increment();
					uck_quorum_check();
					uck_subsys_notify_all(
						UCK_EVENT_NODE_DOWN, node);
					uck_audit_log("node_failure",
						      "node %u declared dead "
						      "after %u missed heartbeats",
						      node->info.node_id,
						      node->missed_heartbeats);
				}
			}
		}

		/* Sleep in 100ms chunks so runtime interval changes take effect quickly */
		{
			unsigned int slept = 0;
			while (!kthread_should_stop() &&
			       uck_state.net_running && slept < interval) {
				unsigned int cur_iv =
					READ_ONCE(uck_hb_interval_ms);
				unsigned int chunk;

				if (cur_iv < 100)
					cur_iv = 100;
				interval = cur_iv;
				if (slept >= interval)
					break;
				chunk = min_t(unsigned int, 100U,
					      interval - slept);
				msleep_interruptible(chunk);
				slept += chunk;
			}
		}
	}

	pr_info("uck: heartbeat thread stopped\n");
	return 0;
}

/* Called from network handler when we receive a heartbeat */
void uck_handle_heartbeat(struct socket *client, struct uck_msg_hdr *hdr)
{
	struct uck_node_stats stats;
	int i, ret;

	if (hdr->payload_len != sizeof(stats))
		return;

	ret = uck_sock_recv(client, &stats, sizeof(stats));
	if (ret < 0)
		return;

	/* Verify HMAC */
	{
		u8 expected_hmac[32];
		uck_compute_hmac(&stats,
				 offsetof(struct uck_node_stats, hmac),
				 expected_hmac);
		if (memcmp(stats.hmac, expected_hmac, 32) != 0) {
			pr_warn_ratelimited("uck: heartbeat HMAC mismatch "
					    "from node %u — dropped\n",
					    stats.node_id);
			atomic_long_inc(&uck_state.err_auth);
			uck_audit_log("auth",
				      "heartbeat HMAC mismatch from node %u",
				      stats.node_id);
			return;
		}
	}

	for (i = 0; i < uck_state.num_nodes; i++) {
		if (uck_state.nodes[i].info.node_id == stats.node_id) {
			bool was_alive = uck_state.nodes[i].alive;

			uck_state.nodes[i].stats = stats;
			uck_state.nodes[i].last_heartbeat_received = jiffies;
			uck_state.nodes[i].alive = true;
			uck_state.nodes[i].missed_heartbeats = 0;
			uck_state.nodes[i].suspect = false;
			if (hdr->flags != 0) {
				uck_state.nodes[i].cpu_features = hdr->flags;
				uck_state.nodes[i].cpu_features_known = true;
			}
			if (!was_alive) {
				uck_quorum_check();
				uck_subsys_notify_all(UCK_EVENT_NODE_UP,
						      &uck_state.nodes[i]);
			}
			break;
		}
	}
}

void uck_get_cluster_info(struct uck_cluster_info *info)
{
	int i;

	uck_update_local_stats();

	memset(info, 0, sizeof(*info));
	info->num_nodes = 1; /* count self */
	info->total_mem = uck_state.local_stats.total_mem;
	info->total_free_mem = uck_state.local_stats.free_mem;
	/* Accumulate in u64 and clamp on output: peer-supplied
	 * nr_cpus/nr_running are u32 and the sums can wrap. */
	{
		u64 total_cpus = uck_state.local_stats.nr_cpus;
		u64 total_running = uck_state.local_stats.nr_running;

		for (i = 0; i < uck_state.num_nodes; i++) {
			struct uck_remote_node *node = &uck_state.nodes[i];
			if (!node->alive)
				continue;
			info->num_nodes++;
			total_cpus += node->stats.nr_cpus;
			info->total_mem += node->stats.total_mem;
			info->total_free_mem += node->stats.free_mem;
			total_running += node->stats.nr_running;
		}
		info->total_cpus = total_cpus > UINT_MAX ? UINT_MAX : (u32)total_cpus;
		info->total_running = total_running > UINT_MAX ? UINT_MAX :
				       (u32)total_running;
	}
}

int uck_force_node_state(struct uck_node_info *info)
{
	struct uck_remote_node *node = NULL;
	int i, idx = -1, ret = 0;

	mutex_lock(&uck_state.lock);
	for (i = 0; i < uck_state.num_nodes; i++) {
		if (uck_state.nodes[i].info.node_id == info->node_id) {
			node = &uck_state.nodes[i];
			idx = i;
			break;
		}
	}

	if (info->flags & UCK_NODE_FLAG_REMOVE) {
		if (node && idx >= 0) {
			int j;

			for (j = idx; j < uck_state.num_nodes; j++)
				mutex_lock(&uck_state.nodes[j].sock_lock);

			if (node->sock) {
				sock_release(node->sock);
				node->sock = NULL;
			}
			node->connected = false;

			for (j = idx; j < uck_state.num_nodes - 1; j++) {
				struct uck_remote_node *dst = &uck_state.nodes[j];
				struct uck_remote_node *src = &uck_state.nodes[j + 1];

				dst->info = src->info;
				dst->sock = src->sock;
				dst->connected = src->connected;
				dst->stats = src->stats;
				dst->last_heartbeat_received = src->last_heartbeat_received;
				dst->alive = src->alive;
				dst->missed_heartbeats = src->missed_heartbeats;
				dst->cpu_features = src->cpu_features;
				dst->cpu_features_known = src->cpu_features_known;
				dst->suspect = src->suspect;
				dst->cgroup_stats = src->cgroup_stats;
			}

			j = uck_state.num_nodes - 1;
			memset(&uck_state.nodes[j].info, 0,
			       sizeof(uck_state.nodes[j].info));
			uck_state.nodes[j].sock = NULL;
			uck_state.nodes[j].connected = false;
			uck_state.nodes[j].alive = false;
			uck_state.nodes[j].suspect = false;
			uck_state.nodes[j].missed_heartbeats = 0;
			uck_state.nodes[j].cpu_features = 0;
			uck_state.nodes[j].cpu_features_known = false;
			uck_state.nodes[j].last_heartbeat_received = 0;
			memset(&uck_state.nodes[j].stats, 0,
			       sizeof(uck_state.nodes[j].stats));
			memset(&uck_state.nodes[j].cgroup_stats, 0,
			       sizeof(uck_state.nodes[j].cgroup_stats));

			for (j = uck_state.num_nodes - 1; j >= idx; j--)
				mutex_unlock(&uck_state.nodes[j].sock_lock);

			uck_state.num_nodes--;
			uck_quorum_check();
		}
		mutex_unlock(&uck_state.lock);
		return 0;
	}

	if (!node) {
		if (info->ip_addr != 0) {
			ret = uck_add_remote_node(info);
			if (ret == 0)
				node = &uck_state.nodes[uck_state.num_nodes - 1];
		} else {
			ret = -ENOENT;
		}
	}
	if (!node) {
		mutex_unlock(&uck_state.lock);
		return ret;
	}

	if (info->flags & UCK_NODE_FLAG_DEAD) {
		node->alive = false;
		node->suspect = false;
		node->missed_heartbeats = 3;
		uck_epoch_increment();
		uck_quorum_check();
		uck_audit_log("node_failure",
			      "node %u declared dead (forced)",
			      info->node_id);
		uck_subsys_notify_all(UCK_EVENT_NODE_DOWN, node);
	} else if (info->flags & UCK_NODE_FLAG_SUSPECT) {
		node->alive = true;
		node->suspect = true;
		node->missed_heartbeats = 1;
		uck_subsys_notify_all(UCK_EVENT_NODE_SUSPECT, node);
	} else if (info->flags & UCK_NODE_FLAG_ALIVE) {
		node->alive = true;
		node->suspect = false;
		node->missed_heartbeats = 0;
		node->last_heartbeat_received = jiffies;
		if (!(info->flags & UCK_NODE_FLAG_NO_AVX)) {
			node->cpu_features = (u32)uck_state.local_cpu_features;
			node->cpu_features_known = true;
		}
		uck_quorum_check();
		uck_subsys_notify_all(UCK_EVENT_NODE_UP, node);
	}

	if (info->flags & UCK_NODE_FLAG_NO_AVX) {
		node->cpu_features = 0;
		node->cpu_features_known = true;
	}

	if (info->flags & UCK_NODE_FLAG_MAX_TASKS) {
		if (uck_state.max_tasks_per_node == 0)
			uck_state.max_tasks_per_node = 4;
		node->cgroup_stats.nr_tasks = uck_state.max_tasks_per_node;
	}

	if (info->flags & UCK_NODE_FLAG_HIGH_MEM) {
		if (node->stats.total_mem == 0)
			node->stats.total_mem = 1024ULL * 1024 * 1024;
		node->stats.free_mem = node->stats.total_mem / 100;
	}

	mutex_unlock(&uck_state.lock);
	return 0;
}

int uck_heartbeat_init(void)
{
	uck_state.heartbeat_interval_ms = READ_ONCE(uck_hb_interval_ms);
	uck_update_local_stats();

	uck_state.heartbeat_thread = kthread_run(uck_heartbeat_thread,
						  NULL, "uck_heartbeat");
	if (IS_ERR(uck_state.heartbeat_thread)) {
		int ret = PTR_ERR(uck_state.heartbeat_thread);
		uck_state.heartbeat_thread = NULL;
		return ret;
	}
	return 0;
}

void uck_heartbeat_stop(void)
{
	if (uck_state.heartbeat_thread) {
		kthread_stop(uck_state.heartbeat_thread);
		uck_state.heartbeat_thread = NULL;
	}
}
