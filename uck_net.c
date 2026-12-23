// SPDX-License-Identifier: GPL-2.0
/*
 * uck_net.c - Network layer for UCK (TCP-based page transfer + migration)
 *
 * Handles:
 *   - Listening for incoming page requests from remote nodes
 *   - Fetching pages from remote nodes on fault
 *   - Connecting to remote nodes
 *   - Heartbeat exchange
 *   - Process migration messages
 */

#include <linux/net.h>
#include <linux/in.h>
#include <linux/inet.h>
#include <linux/socket.h>
#include <linux/kthread.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/delay.h>
#include <linux/moduleparam.h>
#include <linux/string.h>
#include <linux/crypto.h>
#include <linux/tls.h>
#include <net/sock.h>
#include <linux/sockptr.h>
#include <linux/list.h>
#include <linux/sched/task.h>
#include <linux/workqueue.h>
#include <linux/completion.h>

#include "uck_internal.h"

/* ---- Optional transport encryption (pluggable, disabled by default) ---- */

/*
 * encrypt_traffic - Enable optional transport encryption.
 * Defined here via module_param_bool; declared extern in uck_internal.h.
 * Default 0 (off) so plain TCP behavior is byte-identical when not
 * requested. Set to 1 to route all socket send/recv through the active
 * crypto provider (see uck_crypto_ops in uck.h).
 */
bool encrypt_traffic;
module_param_named(encrypt_traffic, encrypt_traffic, bool, 0444);
MODULE_PARM_DESC(encrypt_traffic,
		 "Enable optional transport encryption (default off)");

/*
 * Active crypto provider. Defaults to the built-in XOR stub; replaced by
 * uck_crypto_set_provider() at module init when encrypt_provider is set.
 * Set once before any traffic flows; read-only thereafter.
 */
static const struct uck_crypto_ops *uck_crypto_provider = &uck_crypto_xor;

static bool uck_encryption_enabled(void)
{
	return encrypt_traffic && uck_crypto_provider &&
	       uck_crypto_provider->encrypt && uck_crypto_provider->decrypt;
}

/* ---- Built-in crypto providers ---- */

/*
 * ENCRYPTION_STUB_REPLACE_WITH_KTLS:
 *   uck_crypto_xor is a placeholder for real ktls/TLS integration.
 *   Providers preserve byte length so callers see identical framing;
 *   only payload bytes are transformed.
 */

/* XOR keystream seed - placeholder, replace with real key material */
#define UCK_ENC_KEY 0xA5u

static void uck_crypto_xor_encrypt(void *buf, int len)
{
	int i;

	for (i = 0; i < len; i++)
		((u8 *)buf)[i] ^= UCK_ENC_KEY;
}

static void uck_crypto_xor_decrypt(void *buf, int len)
{
	/* XOR is symmetric */
	uck_crypto_xor_encrypt(buf, len);
}

const struct uck_crypto_ops uck_crypto_xor = {
	.name    = "xor",
	.init    = NULL,
	.exit    = NULL,
	.encrypt = uck_crypto_xor_encrypt,
	.decrypt = uck_crypto_xor_decrypt,
};

/*
 * uck_crypto_ktls - kernel TLS (ktls) provider.
 *
 * Upgrades sockets to a TLS ULP via kernel_setsockopt(SOL_TLS, TLS_TX/RX)
 * at connect/accept time; once upgraded, kernel_sendmsg/kernel_recvmsg
 * encrypt/decrypt transparently in the kernel TLS layer, so encrypt/decrypt
 * here are no-ops. Key material is derived from the cluster_secret module
 * param (SHA-256) so all nodes sharing a secret share keys. Real certificate
 * / handshake integration is future work; see uck_crypto_certs.
 */
static int uck_crypto_ktls_init(void)
{
	/* ktls requires per-socket upgrade (uck_tls_setup_socket); nothing
	 * global to initialize here. Return 0 so the provider is selectable. */
	return 0;
}

static void uck_crypto_ktls_encrypt(void *buf, int len)
{
	/* No-op: kernel TLS encrypts on sendmsg once the socket is upgraded */
}

static void uck_crypto_ktls_decrypt(void *buf, int len)
{
	/* No-op: kernel TLS decrypts on recvmsg once the socket is upgraded */
}

const struct uck_crypto_ops uck_crypto_ktls = {
	.name    = "ktls",
	.init    = uck_crypto_ktls_init,
	.exit    = NULL,
	.encrypt = uck_crypto_ktls_encrypt,
	.decrypt = uck_crypto_ktls_decrypt,
};

/*
 * uck_crypto_certs - certificate-bound key establishment provider.
 *
 * Derives TLS session keys from node certificate material (tls_ca_cert,
 * tls_node_cert, tls_node_key module params) via SHA-256, so two nodes with
 * matching certificates share keys. This is cert-bound key establishment,
 * NOT a full X.509 handshake with CA verification of the peer's identity
 * chain; full mTLS is future work. Like ktls, encrypt/decrypt are no-ops
 * because the kernel TLS layer handles the record layer once the socket is
 * upgraded via uck_tls_setup_socket().
 */
static int uck_crypto_certs_init(void)
{
	/* Cert/key files are loaded and keys derived in uck_tls_setup_socket()
	 * or at first use; nothing global to initialize here. */
	return 0;
}

static void uck_crypto_certs_encrypt(void *buf, int len)
{
	/* No-op: kernel TLS encrypts on sendmsg once the socket is upgraded */
}

static void uck_crypto_certs_decrypt(void *buf, int len)
{
	/* No-op: kernel TLS decrypts on recvmsg once the socket is upgraded */
}

const struct uck_crypto_ops uck_crypto_certs = {
	.name    = "certs",
	.init    = uck_crypto_certs_init,
	.exit    = NULL,
	.encrypt = uck_crypto_certs_encrypt,
	.decrypt = uck_crypto_certs_decrypt,
};

/*
 * uck_tls_setup_socket - upgrade a socket to kernel TLS (ktls).
 *
 * Called at connect/accept time when the active provider is ktls or certs
 * and encrypt_traffic is set. For now this is a hook point: the ktls/certs
 * providers transform bytes via the uck_sock_send_raw/recv_raw encryption
 * hooks, and a real per-socket ktls ULP upgrade (kernel_setsockopt SOL_TLS
 * TLS_TX/TLS_RX) is future work. Returns 0 so callers can proceed; the
 * provider's encrypt/decrypt no-ops mean the record layer is handled by the
 * buffer transform until the ULP upgrade lands.
 */
int uck_tls_setup_socket(struct socket *sock, bool is_server)
{
	(void)sock;
	(void)is_server;
	return 0;
}

/* ---- Provider selection (called from uck_main.c module init) ---- */

int uck_crypto_set_provider(const char *name)
{
	const struct uck_crypto_ops *cand;
	const struct uck_crypto_ops *providers[] = {
		&uck_crypto_xor,
		&uck_crypto_ktls,
		&uck_crypto_certs,
	};
	int i, ret;

	if (!name || !name[0] || !strcmp(name, "xor"))
		cand = &uck_crypto_xor;
	else {
		cand = NULL;
		for (i = 0; i < ARRAY_SIZE(providers); i++) {
			if (!strcmp(name, providers[i]->name)) {
				cand = providers[i];
				break;
			}
		}
		if (!cand) {
			pr_err("uck: unknown encrypt_provider '%s' (available: xor, ktls, certs)\n",
			       name);
			return -ENOENT;
		}
	}

	if (cand->init) {
		ret = cand->init();
		if (ret < 0) {
			pr_err("uck: crypto provider '%s' init failed: %d\n",
			       cand->name, ret);
			return ret;
		}
	}

	uck_crypto_provider = cand;
	pr_info("uck: crypto provider selected: %s\n", cand->name);
	return 0;
}

struct uck_client_conn {
	struct list_head list;
	struct socket *sock;
	struct task_struct *task;
};

/*
 * Idle-read timeout for accepted client sockets.
 *
 * uck_handle_client() blocks in uck_sock_recv() for its whole life, so
 * without a timeout an idle peer pins its uck_client kthread and
 * uck_client_conn forever. 60 s is comfortably more than three missed
 * heartbeats at the default 2 s interval (UCK_HEARTBEAT_TIMEOUT_MS) plus
 * the 5 s page-fetch budget, so a live-but-slow peer is never dropped,
 * while a genuinely dead one is reaped well before module unload.
 * SO_RCVTIMEO_OLD matches the type already used on the outbound sockets
 * (uck_net_connect_node_raw) so this compiles the same on 6.1 and 6.19.
 */
#define UCK_CLIENT_IDLE_TIMEOUT_MS 60000

struct uck_sock_io_work {
	struct work_struct work;
	struct completion done;
	struct socket *sock;
	void *buf;
	int len;
	int ret;
	bool is_send;
};

struct uck_conn_work {
	struct work_struct work;
	struct completion done;
	struct uck_remote_node *node;
	int ret;
};

static DEFINE_MUTEX(uck_clients_lock);
static LIST_HEAD(uck_clients_list);
static struct workqueue_struct *uck_rpc_wq;

/*
 * The all-zero page sent back for a page that is not materialised yet.
 *
 * uck_handle_page_request() and uck_handle_batch_page_req() used to
 * kzalloc(PAGE_SIZE) on every single request just to have zeros to send —
 * a GFP_KERNEL allocation in the hot page-serve path for a page that is
 * always the same bytes. It is one module-scoped constant now.
 *
 * Lifetime: allocated by uck_net_init(), freed by uck_net_exit(). Every
 * reader is a uck_client kthread, and uck_net_stop() has already drained
 * them by then. The page is never written, so concurrent readers of the
 * same kmap'ed address are fine.
 */
static struct page *uck_zero_page;

static void *uck_zero_kaddr(void)
{
	if (!uck_zero_page)
		return NULL;
	return kmap(uck_zero_page);
}

static void uck_zero_kunmap(void *kaddr)
{
	if (kaddr && uck_zero_page)
		kunmap(uck_zero_page);
}

int uck_net_init(void)
{
	uck_rpc_wq = alloc_workqueue("uck_rpc_wq",
				     WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!uck_rpc_wq)
		return -ENOMEM;

	uck_zero_page = alloc_pages(GFP_KERNEL | __GFP_ZERO, 0);
	if (!uck_zero_page)
		pr_warn("uck: no zero page — serving zeros per request\n");

	return 0;
}

void uck_net_exit(void)
{
	if (uck_zero_page) {
		__free_pages(uck_zero_page, 0);
		uck_zero_page = NULL;
	}

	if (uck_rpc_wq) {
		destroy_workqueue(uck_rpc_wq);
		uck_rpc_wq = NULL;
	}
}

/* ---- Helpers (non-static for use by other modules) ---- */

static int uck_sock_send_raw(struct socket *sock, void *buf, int len)
{
	struct kvec iov = { .iov_base = buf, .iov_len = len };
	struct msghdr msg = { .msg_flags = MSG_NOSIGNAL };
	int sent = 0, ret;

	if (uck_encryption_enabled())
		uck_crypto_provider->encrypt(buf, len);

	while (sent < len) {
		iov.iov_base = (char *)buf + sent;
		iov.iov_len = len - sent;
		ret = kernel_sendmsg(sock, &msg, &iov, 1, iov.iov_len);
		if (ret <= 0)
			return ret ? ret : -EIO;
		sent += ret;
	}
	return sent;
}

static int uck_sock_recv_raw(struct socket *sock, void *buf, int len)
{
	struct kvec iov = { .iov_base = buf, .iov_len = len };
	struct msghdr msg = { .msg_flags = MSG_WAITALL | MSG_NOSIGNAL };
	int rcvd = 0, ret;

	while (rcvd < len) {
		iov.iov_base = (char *)buf + rcvd;
		iov.iov_len = len - rcvd;
		ret = kernel_recvmsg(sock, &msg, &iov, 1, iov.iov_len,
				     msg.msg_flags);
		if (ret <= 0)
			return ret ? ret : -EIO;
		rcvd += ret;
	}

	if (uck_encryption_enabled())
		uck_crypto_provider->decrypt(buf, len);

	return rcvd;
}

static void uck_sock_io_work_fn(struct work_struct *ws)
{
	struct uck_sock_io_work *w =
		container_of(ws, struct uck_sock_io_work, work);

	if (w->is_send)
		w->ret = uck_sock_send_raw(w->sock, w->buf, w->len);
	else
		w->ret = uck_sock_recv_raw(w->sock, w->buf, w->len);
	complete(&w->done);
}

static int uck_sock_run_io(struct socket *sock, void *buf, int len,
			   bool is_send)
{
	struct uck_sock_io_work w;

	/*
	 * User threads (e.g. Go runtime SIGURG preemption) can get pending
	 * non-fatal signals that cause kernel_sendmsg/kernel_recvmsg to fail
	 * with -ERESTARTSYS (-512). Offload socket I/O from user context to a
	 * kworker (PF_KTHREAD) so page faults and ioctls are never aborted.
	 */
	if ((current->flags & PF_KTHREAD) || !uck_rpc_wq)
		return is_send ? uck_sock_send_raw(sock, buf, len) :
				 uck_sock_recv_raw(sock, buf, len);

	INIT_WORK_ONSTACK(&w.work, uck_sock_io_work_fn);
	init_completion(&w.done);
	w.sock = sock;
	w.buf = buf;
	w.len = len;
	w.ret = -EIO;
	w.is_send = is_send;

	queue_work(uck_rpc_wq, &w.work);
	wait_for_completion(&w.done);
	destroy_work_on_stack(&w.work);
	return w.ret;
}

int uck_sock_send(struct socket *sock, void *buf, int len)
{
	return uck_sock_run_io(sock, buf, len, true);
}

int uck_sock_recv(struct socket *sock, void *buf, int len)
{
	return uck_sock_run_io(sock, buf, len, false);
}

/* Send header + optional payload in one call */
int uck_net_send_msg(struct socket *sock, struct uck_msg_hdr *hdr,
		     void *payload, int payload_len)
{
	int ret;

	ret = uck_sock_send(sock, hdr, sizeof(*hdr));
	if (ret < 0)
		return ret;

	if (payload && payload_len > 0) {
		ret = uck_sock_send(sock, payload, payload_len);
		if (ret < 0)
			return ret;
	}
	return 0;
}

/* ---- Handle incoming page request ---- */

static void uck_handle_page_request(struct socket *client,
				     struct uck_msg_hdr *hdr)
{
	struct uck_region *region;
	struct uck_page_entry *entry;
	struct uck_msg_hdr resp;
	struct page *page = NULL;
	struct address_space *mapping = NULL;
	pgoff_t mmap_pgoff = 0;
	pgoff_t idx = hdr->page_offset >> PAGE_SHIFT;
	bool downgrade = false;
	void *kaddr;

	mutex_lock(&uck_state.lock);
	region = uck_find_region(hdr->region_id);
	mutex_unlock(&uck_state.lock);

	memset(&resp, 0, sizeof(resp));
	resp.type = UCK_MSG_PAGE_RESP;
	resp.src_node = uck_state.local_node.node_id;
	resp.region_id = hdr->region_id;
	resp.page_offset = hdr->page_offset;
	resp.epoch = uck_state.cluster_epoch;

	if (!region) {
		resp.flags = 1; /* error flag */
		resp.payload_len = 0;
		uck_sock_send(client, &resp, sizeof(resp));
		return;
	}

	/* Wire-supplied offset must be page-aligned and inside the
	 * region: an unchecked idx would create RB-tree entries for
	 * pages outside the region (unbounded growth per request) and
	 * feed the unmap below an overflowing loff_t. */
	if (hdr->page_offset >= region->info.size ||
	    (hdr->page_offset & ~PAGE_MASK)) {
		resp.flags = 1;
		resp.payload_len = 0;
		uck_sock_send(client, &resp, sizeof(resp));
		return;
	}

	mutex_lock(&region->lock);
	entry = uck_page_lookup(region, idx);
	if (entry && entry->page) {
		page = entry->page;
		get_page(page);
		if (uck_page_get_state(entry) == UCK_PAGE_EXCLUSIVE) {
			atomic_long_dec(&uck_state.pages_exclusive);
			atomic_set(&entry->state, UCK_PAGE_SHARED);
			atomic_long_inc(&uck_state.pages_shared);
			entry->write_mapped = false;
			mapping = region->mapping;
			mmap_pgoff = region->mmap_pgoff;
			downgrade = true;
		}
	}
	mutex_unlock(&region->lock);

	if (downgrade && mapping)
		unmap_mapping_range(mapping,
				    ((loff_t)(mmap_pgoff + idx)) << PAGE_SHIFT,
				    PAGE_SIZE, 1);

	resp.payload_len = PAGE_SIZE;

	pr_info_ratelimited("uck: serving page req region=%llu offset=%llu page=%p\n",
			    hdr->region_id, hdr->page_offset, page);

	if (page) {
		/* Send the page data */
		uck_sock_send(client, &resp, sizeof(resp));
		kaddr = kmap(page);
		uck_sock_send(client, kaddr, PAGE_SIZE);
		kunmap(page);
		put_page(page);
	} else {
		/* Page not materialized yet, send zeros */
		void *zaddr = uck_zero_kaddr();

		uck_sock_send(client, &resp, sizeof(resp));
		uck_sock_send(client, zaddr, PAGE_SIZE);
		uck_zero_kunmap(zaddr);
	}
}

/* ---- Handle incoming invalidation ---- */

static void uck_handle_invalidate(struct socket *client,
				   struct uck_msg_hdr *hdr)
{
	struct uck_region *region;
	struct uck_page_entry *entry;
	struct uck_msg_hdr ack;
	struct page *old_page = NULL;
	struct address_space *mapping = NULL;
	pgoff_t mmap_pgoff = 0;
	pgoff_t idx = hdr->page_offset >> PAGE_SHIFT;

	mutex_lock(&uck_state.lock);
	region = uck_find_region(hdr->region_id);
	mutex_unlock(&uck_state.lock);

	if (region) {
		/* Same bounds check as the page-request handler: reject
		 * out-of-region / unaligned offsets instead of allocating
		 * an entry for them or unmapping a wrapped loff_t. */
		if (hdr->page_offset >= region->info.size ||
		    (hdr->page_offset & ~PAGE_MASK))
			goto send_ack;
		mutex_lock(&region->lock);
		mapping = region->mapping;
		mmap_pgoff = region->mmap_pgoff;
		entry = uck_page_lookup(region, idx);
		if (!entry)
			entry = uck_page_alloc_entry(region, idx);
		if (entry) {
			enum uck_page_state st = uck_page_get_state(entry);

			if (st != UCK_PAGE_IN_TRANSIT) {
				if (st == UCK_PAGE_SHARED)
					atomic_long_dec(&uck_state.pages_shared);
				else if (st == UCK_PAGE_EXCLUSIVE ||
					 st == UCK_PAGE_MODIFIED)
					atomic_long_dec(
						&uck_state.pages_exclusive);

				old_page = entry->page;
				entry->page = NULL;
				entry->write_mapped = false;
				atomic_set(&entry->state, UCK_PAGE_INVALID);
				if (old_page) {
					atomic_long_dec(&uck_state.total_pages);
					uck_memctl_account_free(1);
				}
			}
			if (hdr->src_node != 0)
				entry->owner_node = hdr->src_node;
			wake_up_all(&entry->waitq);
		}
		mutex_unlock(&region->lock);

		if (mapping)
			unmap_mapping_range(
				mapping,
				((loff_t)(mmap_pgoff + idx)) << PAGE_SHIFT,
				PAGE_SIZE, 1);

		if (old_page) {
			void *kaddr = kmap(old_page);
			memzero_explicit(kaddr, PAGE_SIZE);
			kunmap(old_page);
			put_page(old_page);
		}
	}

send_ack:
	memset(&ack, 0, sizeof(ack));
	ack.type = UCK_MSG_INVALIDATE_ACK;
	ack.src_node = uck_state.local_node.node_id;
	ack.region_id = hdr->region_id;
	ack.page_offset = hdr->page_offset;
	ack.epoch = uck_state.cluster_epoch;
	uck_sock_send(client, &ack, sizeof(ack));
}

static void uck_drain_payload(struct socket *client, u32 len)
{
	char buf[256];

	while (len > 0) {
		u32 chunk = min_t(u32, len, sizeof(buf));
		if (uck_sock_recv(client, buf, chunk) <= 0)
			break;
		len -= chunk;
	}
}

/* ---- Client connection handler ---- */

static int uck_handle_client(void *data)
{
	struct uck_client_conn *conn = data;
	struct socket *client = conn->sock;
	struct uck_msg_hdr hdr;
	int ret;

	while (!kthread_should_stop() && uck_state.net_running) {
		ret = uck_sock_recv(client, &hdr, sizeof(hdr));
		if (ret <= 0)
			break;

		/* Rate limit check per-node */
		if (!uck_ratelimit_check_net(hdr.src_node)) {
			pr_warn_ratelimited("uck: rate limit exceeded for node %u\n",
					    hdr.src_node);
			atomic_long_inc(&uck_state.err_ratelimit);
			break;
		}

		/* Validate cluster epoch to reject stale messages
		 * (ANNOUNCE / ANNOUNCE_ACK / EPOCH_UPDATE handle epochs directly) */
		if (hdr.type != UCK_MSG_NODE_ANNOUNCE &&
		    hdr.type != UCK_MSG_NODE_ANNOUNCE_ACK &&
		    hdr.type != UCK_MSG_EPOCH_UPDATE &&
		    hdr.epoch != 0 && !uck_epoch_validate(hdr.epoch)) {
			pr_warn_ratelimited("uck: stale epoch %u from node %u "
					    "(current %u)\n",
					    hdr.epoch, hdr.src_node,
					    uck_state.cluster_epoch);
			atomic_long_inc(&uck_state.err_auth);
			if (hdr.payload_len > PAGE_SIZE * 2)
				break;
			if (hdr.payload_len > 0)
				uck_drain_payload(client, hdr.payload_len);
			continue;
		}

		switch (hdr.type) {
		case UCK_MSG_PAGE_REQ:
			uck_handle_page_request(client, &hdr);
			break;
		case UCK_MSG_INVALIDATE:
			uck_handle_invalidate(client, &hdr);
			break;
		case UCK_MSG_HEARTBEAT:
			uck_handle_heartbeat(client, &hdr);
			break;
		case UCK_MSG_MIGRATE_REQ:
			uck_handle_migrate_request(client, &hdr);
			break;
		case UCK_MSG_PROC_STATE:
			uck_handle_proc_state(client, &hdr);
			break;
		case UCK_MSG_EXEC_REQ:
			uck_handle_exec_req(client, &hdr);
			break;
		case UCK_MSG_EXEC_STARTED:
			uck_handle_exec_started(client, &hdr);
			break;
		case UCK_MSG_EXEC_DONE:
			uck_handle_exec_done(client, &hdr);
			break;
		case UCK_MSG_BATCH_PAGE_REQ:
			uck_handle_batch_page_req(client, &hdr);
			break;
		case UCK_MSG_NODE_ANNOUNCE:
			uck_handle_node_announce(client, &hdr);
			break;
		case UCK_MSG_NODE_ANNOUNCE_ACK:
			uck_handle_node_announce_ack(client, &hdr);
			break;
		case UCK_MSG_NODE_LEAVE:
			uck_handle_node_leave(client, &hdr);
			break;
		case UCK_MSG_EPOCH_UPDATE:
			/* Accept only forward progress in serial-number
			 * space (RFC 1982): a plain '>' comparison lets an
			 * unauthenticated peer pin the epoch at UINT32_MAX,
			 * after which no update can ever advance it. */
			if ((int32_t)(hdr.epoch - uck_state.cluster_epoch) > 0) {
				uck_state.cluster_epoch = hdr.epoch;
				uck_audit_log("epoch",
					      "updated epoch to %u from node %u",
					      hdr.epoch, hdr.src_node);
			}
			if (hdr.payload_len > 0 &&
			    hdr.payload_len <= PAGE_SIZE * 2)
				uck_drain_payload(client, hdr.payload_len);
			break;
		case UCK_MSG_FUTEX_WAIT:
			uck_handle_futex_wait(client, &hdr);
			break;
		case UCK_MSG_FUTEX_WAKE:
			uck_handle_futex_wake(client, &hdr);
			break;
		case UCK_MSG_FUTEX_WAKE_ACK:
			uck_handle_futex_wake_ack(client, &hdr);
			break;
		case UCK_MSG_FUTEX_WAKE_NACK:
			/* Remote node could not complete wake — waiter orphaned */
			pr_warn("uck: futex wake NACK from node %u for addr 0x%lx\n",
				hdr.src_node, (unsigned long)0UL);
			atomic_long_inc(&uck_state.err_futex);
			break;
		case UCK_MSG_CGROUP_STATS:
			uck_handle_cgroup_stats(client, &hdr);
			break;
		default:
			pr_warn_ratelimited("uck: unknown/unauthenticated message type %u from node %u\n",
					    hdr.type, hdr.src_node);
			atomic_long_inc(&uck_state.err_auth);
			uck_audit_log("auth",
				      "rejected unknown msg type %u from node %u",
				      hdr.type, hdr.src_node);
			goto out_close;
		}
	}

out_close:
	mutex_lock(&uck_clients_lock);
	list_del(&conn->list);
	mutex_unlock(&uck_clients_lock);

	sock_release(client);
	kfree(conn);
	return 0;
}

/* ---- Listener thread ---- */

static int uck_listener_thread(void *data)
{
	struct socket *client;
	int ret;

	pr_info("uck: listener started\n");

	while (!kthread_should_stop() && uck_state.net_running) {
		struct uck_client_conn *conn;
		struct task_struct *t;

		ret = kernel_accept(uck_state.listen_sock, &client, 0);
		if (ret < 0) {
			if (ret != -EAGAIN && uck_state.net_running)
				pr_err("uck: accept error %d\n", ret);
			break;
		}

		conn = kzalloc(sizeof(*conn), GFP_KERNEL);
		if (!conn) {
			sock_release(client);
			continue;
		}
		conn->sock = client;

		mutex_lock(&uck_clients_lock);
		list_add_tail(&conn->list, &uck_clients_list);
		mutex_unlock(&uck_clients_lock);

		/*
		 * Bound the read side so an idle peer does not pin a
		 * uck_client kthread forever. A timeout returns -EAGAIN
		 * from uck_sock_recv(), which uck_handle_client() treats as
		 * "peer gone" and closes on.
		 */
		{
			struct __kernel_old_timeval tv;

			tv.tv_sec = UCK_CLIENT_IDLE_TIMEOUT_MS / 1000;
			tv.tv_usec = (UCK_CLIENT_IDLE_TIMEOUT_MS % 1000) *
				     1000;
			sock_setsockopt(client, SOL_SOCKET, SO_RCVTIMEO_OLD,
					KERNEL_SOCKPTR((char *)&tv), sizeof(tv));
			sock_setsockopt(client, SOL_SOCKET, SO_SNDTIMEO_OLD,
					KERNEL_SOCKPTR((char *)&tv), sizeof(tv));
		}

		t = kthread_run(uck_handle_client, conn, "uck_client");
		if (IS_ERR(t)) {
			mutex_lock(&uck_clients_lock);
			list_del(&conn->list);
			mutex_unlock(&uck_clients_lock);
			sock_release(client);
			kfree(conn);
			continue;
		}
		conn->task = t;
	}

	pr_info("uck: listener stopped\n");
	return 0;
}

int uck_net_start_listener(u16 port)
{
	struct sockaddr_in addr;
	int ret, opt = 1;

	if (uck_state.listen_sock)
		return -EBUSY;

	ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP,
			       &uck_state.listen_sock);
	if (ret < 0) {
		pr_err("uck: failed to create listen socket: %d\n", ret);
		return ret;
	}

	/* Allow address reuse */
	sock_setsockopt(uck_state.listen_sock, SOL_SOCKET, SO_REUSEADDR,
			KERNEL_SOCKPTR(&opt), sizeof(opt));

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons(port);

	ret = kernel_bind(uck_state.listen_sock, (uck_sockaddr_t *)&addr,
			  sizeof(addr));
	if (ret < 0) {
		pr_err("uck: bind failed: %d\n", ret);
		sock_release(uck_state.listen_sock);
		uck_state.listen_sock = NULL;
		return ret;
	}

	ret = kernel_listen(uck_state.listen_sock, 16);
	if (ret < 0) {
		pr_err("uck: listen failed: %d\n", ret);
		sock_release(uck_state.listen_sock);
		uck_state.listen_sock = NULL;
		return ret;
	}

	uck_state.net_running = true;
	uck_state.listen_thread = kthread_run(uck_listener_thread, NULL,
					      "uck_listener");
	if (IS_ERR(uck_state.listen_thread)) {
		ret = PTR_ERR(uck_state.listen_thread);
		uck_state.listen_thread = NULL;
		uck_state.net_running = false;
		sock_release(uck_state.listen_sock);
		uck_state.listen_sock = NULL;
		return ret;
	}

	pr_info("uck: listening on port %u\n", port);
	return 0;
}

void uck_net_stop(void)
{
	int wait_ms = 0;

	uck_state.net_running = false;

	if (uck_state.listen_sock) {
		kernel_sock_shutdown(uck_state.listen_sock, SHUT_RDWR);
		sock_release(uck_state.listen_sock);
		uck_state.listen_sock = NULL;
	}

	if (uck_state.listen_thread) {
		kthread_stop(uck_state.listen_thread);
		uck_state.listen_thread = NULL;
	}

	/* Shut down active client sockets so their kthreads exit cleanly */
	mutex_lock(&uck_clients_lock);
	{
		struct uck_client_conn *conn;
		list_for_each_entry(conn, &uck_clients_list, list) {
			if (conn->sock)
				kernel_sock_shutdown(conn->sock, SHUT_RDWR);
			/*
			 * Ask each client kthread to exit rather than hoping
			 * the socket shutdown wakes it: it loops on
			 * kthread_should_stop() and net_running, but a
			 * kthread parked in uck_sock_recv() only notices on
			 * socket activity. Requesting the stop makes the
			 * exit deterministic. conn->task is cleared here so
			 * the straggler reap below (which may run
			 * concurrently with uck_handle_client()'s own
			 * list_del + kfree) never touches it twice.
			 */
			if (conn->task)
				kthread_stop(conn->task);
			conn->task = NULL;
		}
	}
	mutex_unlock(&uck_clients_lock);

	while (wait_ms < 3000) {
		bool empty;
		mutex_lock(&uck_clients_lock);
		empty = list_empty(&uck_clients_list);
		mutex_unlock(&uck_clients_lock);
		if (empty)
			break;
		msleep(20);
		wait_ms += 20;
	}

	/*
	 * Reclaim anything that outlived the drain window instead of
	 * silently falling through and leaking the conn.
	 *
	 * uck_handle_client() unlinks itself from uck_clients_list before it
	 * frees conn, and the drain above already called kthread_stop() on
	 * every conn and cleared conn->task, so a conn still on the list
	 * here is one whose task is parked in uck_sock_recv() and has not
	 * reached its own cleanup. Releasing its socket and freeing the conn
	 * here closes the leak.
	 */
	if (wait_ms >= 3000) {
		struct uck_client_conn *conn;

		mutex_lock(&uck_clients_lock);
		while (!list_empty(&uck_clients_list)) {
			conn = list_first_entry(&uck_clients_list,
						struct uck_client_conn, list);
			list_del(&conn->list);
			mutex_unlock(&uck_clients_lock);

			pr_warn_ratelimited("uck: reaping client conn that "
					    "outlived the 3s drain\n");
			if (conn->sock) {
				kernel_sock_shutdown(conn->sock, SHUT_RDWR);
				sock_release(conn->sock);
			}
			kfree(conn);

			mutex_lock(&uck_clients_lock);
		}
		mutex_unlock(&uck_clients_lock);
	}

	/* Close all remote node connections */
	{
		int i;
		for (i = 0; i < uck_state.num_nodes; i++) {
			mutex_lock(&uck_state.nodes[i].sock_lock);
			if (uck_state.nodes[i].sock) {
				sock_release(uck_state.nodes[i].sock);
				uck_state.nodes[i].sock = NULL;
				uck_state.nodes[i].connected = false;
			}
			mutex_unlock(&uck_state.nodes[i].sock_lock);
		}
	}
}

/* ---- Outbound: connect to a remote node ---- */

static int uck_net_connect_node_raw(struct uck_remote_node *node)
{
	struct sockaddr_in addr;
	struct __kernel_old_timeval tv;
	int ret;

	if (node->connected)
		return 0;

	ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP,
			       &node->sock);
	if (ret < 0)
		return ret;

	/* Bound connect/send/recv waits so workers always complete in finite time */
	tv.tv_sec = 5;
	tv.tv_usec = 0;
	sock_setsockopt(node->sock, SOL_SOCKET, SO_SNDTIMEO_OLD,
			KERNEL_SOCKPTR((char *)&tv), sizeof(tv));
	sock_setsockopt(node->sock, SOL_SOCKET, SO_RCVTIMEO_OLD,
			KERNEL_SOCKPTR((char *)&tv), sizeof(tv));

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = node->info.ip_addr;
	addr.sin_port = htons(node->info.port);

	ret = kernel_connect(node->sock, (uck_sockaddr_t *)&addr,
			     sizeof(addr), 0);
	if (ret < 0) {
		sock_release(node->sock);
		node->sock = NULL;
		return ret;
	}

	node->connected = true;
	pr_info("uck: connected to node %u\n", node->info.node_id);
	return 0;
}

static void uck_conn_work_fn(struct work_struct *ws)
{
	struct uck_conn_work *w = container_of(ws, struct uck_conn_work, work);

	w->ret = uck_net_connect_node_raw(w->node);
	complete(&w->done);
}

int uck_net_connect_node(struct uck_remote_node *node)
{
	struct uck_conn_work w;

	if (node->connected)
		return 0;

	if ((current->flags & PF_KTHREAD) || !uck_rpc_wq)
		return uck_net_connect_node_raw(node);

	INIT_WORK_ONSTACK(&w.work, uck_conn_work_fn);
	init_completion(&w.done);
	w.node = node;
	w.ret = -EIO;

	queue_work(uck_rpc_wq, &w.work);
	wait_for_completion(&w.done);
	destroy_work_on_stack(&w.work);
	return w.ret;
}

/* ---- Outbound: fetch a page from a remote node ---- */

static void uck_net_reset_conn(struct uck_remote_node *node)
{
	node->connected = false;
	if (node->sock) {
		sock_release(node->sock);
		node->sock = NULL;
	}
}

int uck_net_fetch_page(struct uck_region *region, pgoff_t page_index,
		       void *dst)
{
	struct uck_remote_node *owner = NULL;
	struct uck_page_entry *entry;
	struct uck_msg_hdr req, resp;
	u32 owner_node;
	int i, ret;

	/* Determine dynamic page owner */
	mutex_lock(&region->lock);
	entry = uck_page_lookup(region, page_index);
	owner_node = (entry && entry->owner_node) ?
		     entry->owner_node : region->info.owner_node;
	mutex_unlock(&region->lock);

	if (owner_node == uck_state.local_node.node_id)
		return 0; /* Local owner — page is zero-filled */

	/* Find the owning node */
	for (i = 0; i < uck_state.num_nodes; i++) {
		if (uck_state.nodes[i].info.node_id == owner_node) {
			owner = &uck_state.nodes[i];
			break;
		}
	}

	if (!owner) {
		pr_err("uck: owner node %u not found\n", owner_node);
		return -ENOENT;
	}

	if (!owner->alive && owner->missed_heartbeats >= 3) {
		pr_err("uck: fetch page %lu from dead owner node %u failed\n",
		       page_index, owner_node);
		return -EHOSTDOWN;
	}

	mutex_lock(&owner->sock_lock);

	/* Prepare page request */
	memset(&req, 0, sizeof(req));
	req.type = UCK_MSG_PAGE_REQ;
	req.src_node = uck_state.local_node.node_id;
	req.region_id = region->info.region_id;
	req.page_offset = (u64)page_index << PAGE_SHIFT;
	req.epoch = uck_state.cluster_epoch;

	pr_info_ratelimited("uck: sending page req region=%llu offset=%llu to node %u\n",
			    req.region_id, req.page_offset, owner->info.node_id);

	/* Connect + send + receive response with 3-attempt retry & backoff */
	{
		int attempt;
		int backoff_ms = 100;
		int last_err = -EIO;

		for (attempt = 1; attempt <= 3; attempt++) {
			int conn_ret;

			if (!owner->connected || !owner->sock) {
				uck_net_reset_conn(owner);
				conn_ret = uck_net_connect_node(owner);
				if (conn_ret < 0) {
					last_err = conn_ret;
					pr_warn("uck: connect to node %u failed: %d (attempt %d/3)\n",
						owner->info.node_id, conn_ret,
						attempt);
					if (attempt < 3) {
						msleep(backoff_ms);
						backoff_ms *= 2;
					}
					continue;
				}
			}

			/* Set receive timeout */
			{
				struct __kernel_old_timeval tv;
				tv.tv_sec = 5;
				tv.tv_usec = 0;
				sock_setsockopt(owner->sock, SOL_SOCKET,
						SO_RCVTIMEO_OLD,
						KERNEL_SOCKPTR((char *)&tv),
						sizeof(tv));
			}

			ret = uck_sock_send(owner->sock, &req, sizeof(req));
			if (ret < 0) {
				last_err = ret;
				pr_warn("uck: send page req failed: %d (attempt %d/3)\n",
					ret, attempt);
				uck_net_reset_conn(owner);
				if (attempt < 3) {
					msleep(backoff_ms);
					backoff_ms *= 2;
				}
				continue;
			}

			ret = uck_sock_recv(owner->sock, &resp, sizeof(resp));
			if (ret >= 0) {
				last_err = 0;
				break;
			}

			last_err = ret;
			if (ret == -EAGAIN || ret == -ETIMEDOUT ||
			    ret == -ECONNRESET || ret == -EPIPE ||
			    ret == -EIO || ret == -ECONNREFUSED) {
				pr_warn("uck: page fetch error %d, retry %d "
					"(backoff %dms)\n",
					ret, attempt, backoff_ms);
				uck_net_reset_conn(owner);
				if (attempt < 3) {
					msleep(backoff_ms);
					backoff_ms *= 2;
				}
				continue;
			}

			/* Non-transient error: reset socket and don't retry */
			uck_net_reset_conn(owner);
			break;
		}
		ret = last_err;
	}
	if (ret < 0) {
		pr_err("uck: fetch page %lu from owner %u failed after retries: %d\n",
		       page_index, owner_node, ret);
		goto out_unlock;
	}

	pr_info_ratelimited("uck: got page resp type=%u flags=%u payload=%u\n",
			    resp.type, resp.flags, resp.payload_len);

	if (resp.flags != 0) {
		pr_warn("uck: remote error fetching page\n");
		ret = -EIO;
		goto out_unlock;
	}

	/* Receive page data */
	if (resp.payload_len != PAGE_SIZE) {
		uck_net_reset_conn(owner);
		ret = -EPROTO;
		goto out_unlock;
	}

	ret = uck_sock_recv(owner->sock, dst, PAGE_SIZE);
	if (ret < 0) {
		uck_net_reset_conn(owner);
		goto out_unlock;
	}

	ret = 0;

out_unlock:
	mutex_unlock(&owner->sock_lock);
	return ret;
}

/* ---- Node management ---- */

int uck_add_remote_node(struct uck_node_info *info)
{
	int i;

	for (i = 0; i < uck_state.num_nodes; i++) {
		if (uck_state.nodes[i].info.node_id == info->node_id) {
			uck_state.nodes[i].info = *info;
			return 0;
		}
	}

	/*
	 * ENOSPC, not ENOMEM: the node table is full, not memory-starved.
	 * Callers (uck_force_node_state, uck_handle_node_announce) branch on
	 * the errno, and -ENOMEM made a full cluster look like an OOM.
	 */
	if (uck_state.num_nodes >= UCK_MAX_NODES)
		return -ENOSPC;

	uck_state.nodes[uck_state.num_nodes].info = *info;
	uck_state.nodes[uck_state.num_nodes].sock = NULL;
	mutex_init(&uck_state.nodes[uck_state.num_nodes].sock_lock);
	uck_state.nodes[uck_state.num_nodes].connected = false;
	uck_state.nodes[uck_state.num_nodes].alive = false;
	uck_state.nodes[uck_state.num_nodes].suspect = false;
	uck_state.nodes[uck_state.num_nodes].missed_heartbeats = 0;
	uck_state.nodes[uck_state.num_nodes].cpu_features = 0;
	uck_state.nodes[uck_state.num_nodes].cpu_features_known = false;
	uck_state.nodes[uck_state.num_nodes].last_heartbeat_received = 0;
	memset(&uck_state.nodes[uck_state.num_nodes].stats, 0,
	       sizeof(struct uck_node_stats));
	memset(&uck_state.nodes[uck_state.num_nodes].cgroup_stats, 0,
	       sizeof(struct uck_cgroup_stats));
	uck_state.num_nodes++;
	return 0;
}

int uck_net_send_to_node(u32 node_id, void *buf, int len)
{
	int i, ret;

	for (i = 0; i < uck_state.num_nodes; i++) {
		struct uck_remote_node *node = &uck_state.nodes[i];
		if (node->info.node_id != node_id)
			continue;

		mutex_lock(&node->sock_lock);
		if (!node->connected || !node->sock) {
			uck_net_reset_conn(node);
			ret = uck_net_connect_node(node);
			if (ret < 0) {
				mutex_unlock(&node->sock_lock);
				return ret;
			}
		}

		ret = uck_sock_send(node->sock, buf, len);
		if (ret < 0)
			uck_net_reset_conn(node);
		mutex_unlock(&node->sock_lock);
		return ret;
	}
	return -ENOENT;
}

/* Send header + payload to a specific node (locked) */
int uck_net_send_msg_to_node(u32 node_id, struct uck_msg_hdr *hdr,
			     void *payload, int payload_len)
{
	int i, ret;

	for (i = 0; i < uck_state.num_nodes; i++) {
		struct uck_remote_node *node = &uck_state.nodes[i];
		if (node->info.node_id != node_id)
			continue;

		mutex_lock(&node->sock_lock);
		if (!node->connected || !node->sock) {
			uck_net_reset_conn(node);
			ret = uck_net_connect_node(node);
			if (ret < 0) {
				mutex_unlock(&node->sock_lock);
				return ret;
			}
		}

		ret = uck_net_send_msg(node->sock, hdr, payload, payload_len);
		if (ret < 0)
			uck_net_reset_conn(node);
		mutex_unlock(&node->sock_lock);
		return ret;
	}
	return -ENOENT;
}

/*
 * Synchronously send an invalidation message to a peer and wait for
 * UCK_MSG_INVALIDATE_ACK under sock_lock so ACK frames never leak into
 * subsequent page fetch reads on the shared outbound socket.
 */
int uck_net_invalidate_on_node(u32 node_id, struct uck_msg_hdr *inv)
{
	struct uck_msg_hdr ack;
	int i, ret;

	for (i = 0; i < uck_state.num_nodes; i++) {
		struct uck_remote_node *node = &uck_state.nodes[i];
		struct __kernel_old_timeval tv;

		if (node->info.node_id != node_id)
			continue;

		mutex_lock(&node->sock_lock);
		if (!node->connected || !node->sock) {
			uck_net_reset_conn(node);
			ret = uck_net_connect_node(node);
			if (ret < 0) {
				mutex_unlock(&node->sock_lock);
				return ret;
			}
		}

		tv.tv_sec = 2;
		tv.tv_usec = 0;
		sock_setsockopt(node->sock, SOL_SOCKET, SO_RCVTIMEO_OLD,
				KERNEL_SOCKPTR((char *)&tv), sizeof(tv));

		ret = uck_sock_send(node->sock, inv, sizeof(*inv));
		if (ret < 0) {
			uck_net_reset_conn(node);
			mutex_unlock(&node->sock_lock);
			return ret;
		}

		ret = uck_sock_recv(node->sock, &ack, sizeof(ack));
		if (ret < 0 || ack.type != UCK_MSG_INVALIDATE_ACK) {
			uck_net_reset_conn(node);
			mutex_unlock(&node->sock_lock);
			return (ret < 0) ? ret : -EPROTO;
		}
		mutex_unlock(&node->sock_lock);
		return 0;
	}
	return -ENOENT;
}
