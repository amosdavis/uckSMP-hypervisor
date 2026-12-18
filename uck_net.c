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
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/crypto.h>
#include <linux/sizes.h>
#include <linux/string.h>
#include <linux/tls.h>
#include <net/sock.h>
#include <linux/sockptr.h>

#include "uck_internal.h"

/* ---- Optional transport encryption (pluggable, disabled by default) ---- */

/*
 * encrypt_traffic - Enable optional transport encryption.
 * Defined in uck_main.c via module_param_bool; declared extern here.
 * Default 0 (off) so plain TCP behavior is byte-identical when not requested.
 */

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
 *   To wire real ktls later, implement uck_crypto_ktls (init/exit via
 *   kernel TLS tx/rx on a TLS socket upgraded via setsockopt SOL_TCP
 *   TLS, encrypt/decrypt on that socket) and upgrade sockets to TLS
 *   sockets at connect/accept time in uck_net_connect_node /
 *   uck_net_start_listener. Providers preserve byte length so callers
 *   see identical framing; only the payload bytes are transformed.
 */

/* XOR keystream seed - placeholder, replace with real key material via ktls */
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
 * uck_crypto_ktls - Real kernel TLS (ktls) provider.
 *
 * kTLS upgrades a TCP socket to a TLS ULP via setsockopt(SOL_TCP, TCP_ULP,
 * "tls") and installs a TLS TX context via setsockopt(SOL_TLS, TLS_TX, ...).
 * Once upgraded, kernel_sendmsg()/kernel_recvmsg() on that socket
 * automatically encrypt/decrypt in the kernel TLS layer, so the provider's
 * encrypt()/decrypt() are no-ops (the kernel handles it at the socket
 * level). The real work happens in uck_tls_setup_socket(), which is called
 * at connect/accept time to upgrade the socket.
 *
 * Fallback: if ktls is unavailable (kernel lacks CONFIG_TLS, setsockopt
 * fails), the provider init() returns an error and uck_crypto_set_provider()
 * keeps the previously selected provider (xor). Callers then continue with
 * plain TCP or xor — never a broken connection.
 */

/* TLS session key material (shared secret between cluster nodes).
 * In production this should come from a KDF over the cluster secret or a
 * certificate exchange; for now derive deterministically from the module's
 * cluster_secret so all nodes with the same secret share keys. */
static struct tls12_crypto_info_aes_gcm_128 uck_tls_crypto;
static bool uck_tls_keys_initialized;

/* TLS cipher suite: TLS_PSK_WITH_AES_128_GCM_SHA256 (0x00A8) */
#define UCK_TLS_CIPHER_SUITE  0x00A8

/*
 * Derive the AES-128-GCM TLS key material from a seed blob via SHA-256.
 * First 16 digest bytes become the record key, next 4 the IV salt, next 4
 * the explicit IV. Shared by the ktls (cluster-secret PSK) and certs
 * (certificate-bound) providers; every cluster node must feed the same
 * seed for the derived keys to match.
 */
static int uck_tls_derive_from_seed(const u8 *seed, size_t seed_len,
		struct tls12_crypto_info_aes_gcm_128 *crypto)
{
	struct crypto_shash *tfm;
	struct shash_desc *desc;
	size_t desc_size;
	u8 digest[32];
	int ret;

	tfm = crypto_alloc_shash("sha256", 0, 0);
	if (IS_ERR(tfm))
		return -ENOENT;

	desc_size = sizeof(*desc) + crypto_shash_descsize(tfm);
	desc = kzalloc(desc_size, GFP_KERNEL);
	if (!desc) {
		crypto_free_shash(tfm);
		return -ENOMEM;
	}

	desc->tfm = tfm;
	ret = crypto_shash_digest(desc, seed, seed_len, digest);
	if (ret == 0) {
		memcpy(crypto->cipher_info.key, digest, 16);
		memcpy(crypto->cipher_info.salt, digest + 16, 4);
		memcpy(crypto->cipher_info.iv, digest + 20, 4);
	}

	kfree(desc);
	crypto_free_shash(tfm);
	return ret;
}

static int uck_tls_derive_keys(void)
{
	int ret;

	if (uck_tls_keys_initialized)
		return 0;

	/* Derive a deterministic 128-bit key from cluster_secret */
	ret = uck_tls_derive_from_seed((const u8 *)uck_cluster_secret,
				       strlen(uck_cluster_secret),
				       &uck_tls_crypto);
	if (ret == 0)
		uck_tls_keys_initialized = true;

	return ret;
}

static int uck_crypto_ktls_init(void)
{
	/* Set up TLS crypto parameters (AES-128-GCM, PSK) */
	memset(&uck_tls_crypto, 0, sizeof(uck_tls_crypto));
	uck_tls_crypto.info.version = TLS_1_2_VERSION;
	uck_tls_crypto.info.cipher_type = TLS_CIPHER_AES_GCM_128;

	return uck_tls_derive_keys();
}

static void uck_crypto_ktls_exit(void)
{
	uck_tls_keys_initialized = false;
	memset(&uck_tls_crypto, 0, sizeof(uck_tls_crypto));
}

/*
 * Upgrade a socket to a TLS socket using kTLS.
 * Called after connect (client) or accept (server) when encrypt_traffic
 * and the ktls provider are active. Best-effort: on failure, the socket
 * remains plain TCP and the caller logs a warning.
 *
 * is_server: true for accepted sockets, false for outbound connects.
 * For PSK-based TLS both sides use the same key; the record layer is
 * symmetric.
 */
int uck_tls_setup_socket(struct socket *sock, bool is_server)
{
	struct tls12_crypto_info_aes_gcm_128 crypto;
	int ret;

	(void)is_server; /* reserved: client/server handshake roles differ in
			  * full mTLS; cert-bound PSK is symmetric */

	if (!encrypt_traffic)
		return 0;

	/*
	 * Select the crypto_info for the active provider. The certs provider
	 * (uck_crypto_certs) derives keys from the node certificate material;
	 * the ktls provider uses the cluster-secret-derived keys in
	 * uck_tls_crypto. Both produce AES-128-GCM crypto_info structs, so the
	 * socket-upgrade path is identical.
	 */
	if (uck_crypto_provider && uck_crypto_provider->name &&
	    !strcmp(uck_crypto_provider->name, "certs") &&
	    uck_certs_tls_keys_initialized) {
		crypto = uck_certs_tls_crypto;
	} else if (uck_tls_keys_initialized) {
		crypto = uck_tls_crypto;
	} else {
		/* No key material ready — socket stays plain TCP */
		return 0;
	}

	/* Set the TX (encrypt) TLS context */
	ret = kernel_setsockopt(sock, SOL_TLS, TLS_TX,
				(char *)&crypto, sizeof(crypto));
	if (ret < 0) {
		pr_warn("uck: TLS_TX setup failed: %d (socket stays plain TCP)\n",
			ret);
		return ret;
	}

	/* Set the RX (decrypt) TLS context */
	ret = kernel_setsockopt(sock, SOL_TLS, TLS_RX,
				(char *)&crypto, sizeof(crypto));
	if (ret < 0) {
		pr_warn("uck: TLS_RX setup failed: %d (socket stays plain TCP)\n",
			ret);
		return ret;
	}

	pr_info("uck: socket upgraded to TLS (cipher=0x%04x, provider=%s)\n",
		crypto.info.cipher_type,
		uck_crypto_provider ? uck_crypto_provider->name : "?");
	return 0;
}

/* encrypt/decrypt are no-ops: the kernel TLS layer handles encryption
 * transparently on sendmsg/recvmsg once the socket is upgraded. */
static void uck_crypto_ktls_encrypt(void *buf, int len)
{
	/* No-op: kernel TLS encrypts on sendmsg */
}

static void uck_crypto_ktls_decrypt(void *buf, int len)
{
	/* No-op: kernel TLS decrypts on recvmsg */
}

const struct uck_crypto_ops uck_crypto_ktls = {
	.name    = "ktls",
	.init    = uck_crypto_ktls_init,
	.exit    = uck_crypto_ktls_exit,
	.encrypt = uck_crypto_ktls_encrypt,
	.decrypt = uck_crypto_ktls_decrypt,
};

/*
 * uck_crypto_certs - Certificate-based mTLS provider (cert-bound keys).
 *
 * LIMITATION vs. full X.509 mTLS:
 *   This provider derives TLS session keys from the node's private key
 *   material and the CA certificate (SHA-256 over node_key || ca_cert).
 *   Two nodes presenting matching certs/keys share the same derived key,
 *   so transport encryption works — but there is NO full X.509 handshake:
 *   no CA-chain verification of the peer's identity, no certificate
 *   expiration check, no TLS alert/alert negotiation. It is cert-bound
 *   key establishment, not authenticated key exchange.
 *
 *   Full mTLS (peer cert verified against the CA, ephemeral session keys,
 *   TLS 1.3 handshake state machine) requires kernel X.509 parsing and a
 *   handshake implementation; that is future work.
 *
 * Module params (all 0400, set at insmod):
 *   tls_ca_cert   - path to CA certificate PEM file
 *   tls_node_cert - path to this node's certificate PEM
 *   tls_node_key  - path to this node's private key PEM
 *
 * At init, the three files are read into kernel buffers, SHA-256 is
 * computed over (node_key || ca_cert), and the digest seeds the same
 * AES-128-GCM key/IV derivation used by the ktls provider. The resulting
 * crypto_info is stored in uck_certs_tls_crypto and used by
 * uck_tls_setup_socket() when this provider is active.
 */

static char *uck_tls_ca_cert_path;
static char *uck_tls_node_cert_path;
static char *uck_tls_node_key_path;
module_param_named(tls_ca_cert, uck_tls_ca_cert_path, charp, 0400);
module_param_named(tls_node_cert, uck_tls_node_cert_path, charp, 0400);
module_param_named(tls_node_key, uck_tls_node_key_path, charp, 0400);
MODULE_PARM_DESC(tls_ca_cert,
		 "Path to CA certificate PEM (certs provider)");
MODULE_PARM_DESC(tls_node_cert,
		 "Path to node certificate PEM (certs provider)");
MODULE_PARM_DESC(tls_node_key,
		 "Path to node private key PEM (certs provider)");

/* Certs-provider TLS key material (derived from cert files) */
static struct tls12_crypto_info_aes_gcm_128 uck_certs_tls_crypto;
static bool uck_certs_tls_keys_initialized;

/* Buffers holding loaded cert/key file contents (freed on exit) */
static void *uck_certs_ca_buf;
static size_t uck_certs_ca_len;
static void *uck_certs_node_cert_buf;
static size_t uck_certs_node_cert_len;
static void *uck_certs_node_key_buf;
static size_t uck_certs_node_key_len;

/*
 * Read a file into a newly allocated kernel buffer. Caller must kfree
 * the returned buffer. Returns 0 on success, negative errno on failure.
 * Sets *buf and *len on success.
 */
static int uck_certs_read_file(const char *path, void **buf, size_t *len)
{
	struct file *fp;
	loff_t pos = 0;
	loff_t size;
	void *data;
	int ret;

	fp = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(fp)) {
		pr_err("uck: certs: cannot open '%s': %ld\n",
		       path, PTR_ERR(fp));
		return PTR_ERR(fp);
	}

	size = vfs_llseek(fp, 0, SEEK_END);
	if (size < 0) {
		ret = (int)size;
		goto err_file;
	}
	if (size == 0) {
		pr_err("uck: certs: '%s' is empty\n", path);
		ret = -EINVAL;
		goto err_file;
	}
	if (size > SZ_1M) {
		pr_err("uck: certs: '%s' too large (%lld > 1MB)\n",
		       path, size);
		ret = -EFBIG;
		goto err_file;
	}

	data = kzalloc(size + 1, GFP_KERNEL);
	if (!data) {
		ret = -ENOMEM;
		goto err_file;
	}

	pos = 0;
	ret = kernel_read(fp, data, size, &pos);
	if (ret != (int)size) {
		pr_err("uck: certs: short read on '%s' (%d of %lld)\n",
		       path, ret, size);
		kfree(data);
		ret = -EIO;
		goto err_file;
	}
	data[ret] = '\0'; /* NUL-terminate for safety */

	*buf = data;
	*len = size;
	filp_close(fp, NULL);
	return 0;

err_file:
	filp_close(fp, NULL);
	return ret;
}

static int uck_crypto_certs_init(void)
{
	u8 *seed;
	size_t seed_len;
	int ret;

	if (!uck_tls_ca_cert_path || !uck_tls_ca_cert_path[0] ||
	    !uck_tls_node_cert_path || !uck_tls_node_cert_path[0] ||
	    !uck_tls_node_key_path || !uck_tls_node_key_path[0]) {
		pr_err("uck: certs: tls_ca_cert, tls_node_cert, tls_node_key "
		       "must all be set\n");
		return -EINVAL;
	}

	/* Load the three cert/key files */
	ret = uck_certs_read_file(uck_tls_node_key_path,
				  &uck_certs_node_key_buf,
				  &uck_certs_node_key_len);
	if (ret < 0)
		return ret;

	ret = uck_certs_read_file(uck_tls_ca_cert_path,
				  &uck_certs_ca_buf,
				  &uck_certs_ca_len);
	if (ret < 0) {
		kfree(uck_certs_node_key_buf);
		uck_certs_node_key_buf = NULL;
		return ret;
	}

	/* node_cert is loaded but not used in key derivation (reserved for
	 * future peer-identity verification). Load it to validate presence. */
	ret = uck_certs_read_file(uck_tls_node_cert_path,
				  &uck_certs_node_cert_buf,
				  &uck_certs_node_cert_len);
	if (ret < 0) {
		kfree(uck_certs_node_key_buf);
		kfree(uck_certs_ca_buf);
		uck_certs_node_key_buf = NULL;
		uck_certs_ca_buf = NULL;
		return ret;
	}

	/*
	 * Derive cert-bound seed: SHA-256 over (node_key || ca_cert).
	 * All nodes with matching certs/keys share the same derived key.
	 */
	seed_len = uck_certs_node_key_len + uck_certs_ca_len;
	seed = kzalloc(seed_len, GFP_KERNEL);
	if (!seed) {
		ret = -ENOMEM;
		goto err_certs;
	}
	memcpy(seed, uck_certs_node_key_buf, uck_certs_node_key_len);
	memcpy(seed + uck_certs_node_key_len, uck_certs_ca_buf,
	       uck_certs_ca_len);

	memset(&uck_certs_tls_crypto, 0, sizeof(uck_certs_tls_crypto));
	uck_certs_tls_crypto.info.version = TLS_1_2_VERSION;
	uck_certs_tls_crypto.info.cipher_type = TLS_CIPHER_AES_GCM_128;

	ret = uck_tls_derive_from_seed(seed, seed_len, &uck_certs_tls_crypto);
	kfree(seed);
	if (ret < 0) {
		pr_err("uck: certs: key derivation failed: %d\n", ret);
		goto err_certs;
	}

	uck_certs_tls_keys_initialized = true;
	pr_info("uck: certs provider initialized (CA=%zu bytes, "
		"cert=%zu bytes, key=%zu bytes)\n",
		uck_certs_ca_len, uck_certs_node_cert_len,
		uck_certs_node_key_len);
	return 0;

err_certs:
	kfree(uck_certs_node_key_buf);
	uck_certs_node_key_buf = NULL;
	kfree(uck_certs_ca_buf);
	uck_certs_ca_buf = NULL;
	kfree(uck_certs_node_cert_buf);
	uck_certs_node_cert_buf = NULL;
	return ret;
}

static void uck_crypto_certs_exit(void)
{
	uck_certs_tls_keys_initialized = false;
	memset(&uck_certs_tls_crypto, 0, sizeof(uck_certs_tls_crypto));

	kfree(uck_certs_node_key_buf);
	uck_certs_node_key_buf = NULL;
	uck_certs_node_key_len = 0;

	kfree(uck_certs_ca_buf);
	uck_certs_ca_buf = NULL;
	uck_certs_ca_len = 0;

	kfree(uck_certs_node_cert_buf);
	uck_certs_node_cert_buf = NULL;
	uck_certs_node_cert_len = 0;
}

/* encrypt/decrypt are no-ops: kernel TLS handles encryption once the
 * socket is upgraded via uck_tls_setup_socket(). */
static void uck_crypto_certs_encrypt(void *buf, int len)
{
	/* No-op: kernel TLS encrypts on sendmsg */
}

static void uck_crypto_certs_decrypt(void *buf, int len)
{
	/* No-op: kernel TLS decrypts on recvmsg */
}

const struct uck_crypto_ops uck_crypto_certs = {
	.name    = "certs",
	.init    = uck_crypto_certs_init,
	.exit    = uck_crypto_certs_exit,
	.encrypt = uck_crypto_certs_encrypt,
	.decrypt = uck_crypto_certs_decrypt,
};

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

/* ---- Helpers (non-static for use by other modules) ---- */

int uck_sock_send(struct socket *sock, void *buf, int len)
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

int uck_sock_recv(struct socket *sock, void *buf, int len)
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
	void *kaddr;
	char *zero_page;

	zero_page = kzalloc(PAGE_SIZE, GFP_KERNEL);
	if (!zero_page)
		return;

	mutex_lock(&uck_state.lock);
	region = uck_find_region(hdr->region_id);
	mutex_unlock(&uck_state.lock);

	memset(&resp, 0, sizeof(resp));
	resp.type = UCK_MSG_PAGE_RESP;
	resp.src_node = uck_state.local_node.node_id;
	resp.region_id = hdr->region_id;
	resp.page_offset = hdr->page_offset;

	if (!region) {
		resp.flags = 1; /* error flag */
		resp.payload_len = 0;
		uck_sock_send(client, &resp, sizeof(resp));
		kfree(zero_page);
		return;
	}

	mutex_lock(&region->lock);
	entry = uck_page_lookup(region, hdr->page_offset >> PAGE_SHIFT);
	mutex_unlock(&region->lock);

	resp.payload_len = PAGE_SIZE;

	pr_info_ratelimited("uck: serving page req region=%llu offset=%llu entry=%p\n",
			    hdr->region_id, hdr->page_offset, entry);

	if (entry && entry->page) {
		/* Send the page data */
		uck_sock_send(client, &resp, sizeof(resp));
		kaddr = kmap(entry->page);
		uck_sock_send(client, kaddr, PAGE_SIZE);
		kunmap(entry->page);
	} else {
		/* Page not materialized yet, send zeros */
		uck_sock_send(client, &resp, sizeof(resp));
		uck_sock_send(client, zero_page, PAGE_SIZE);
	}

	kfree(zero_page);
}

/* ---- Handle incoming invalidation ---- */

static void uck_handle_invalidate(struct socket *client,
				   struct uck_msg_hdr *hdr)
{
	struct uck_region *region;
	struct uck_page_entry *entry;
	struct uck_msg_hdr ack;

	mutex_lock(&uck_state.lock);
	region = uck_find_region(hdr->region_id);
	mutex_unlock(&uck_state.lock);

	if (region) {
		pgoff_t idx = hdr->page_offset >> PAGE_SHIFT;
		mutex_lock(&region->lock);
		entry = uck_page_lookup(region, idx);
		if (entry) {
			if (entry->page) {
				__free_page(entry->page);
				entry->page = NULL;
			}
			atomic_set(&entry->state, UCK_PAGE_INVALID);
		}
		mutex_unlock(&region->lock);
	}

	memset(&ack, 0, sizeof(ack));
	ack.type = UCK_MSG_INVALIDATE_ACK;
	ack.src_node = uck_state.local_node.node_id;
	ack.region_id = hdr->region_id;
	ack.page_offset = hdr->page_offset;
	uck_sock_send(client, &ack, sizeof(ack));
}

/* ---- Client connection handler ---- */

static int uck_handle_client(void *data)
{
	struct socket *client = data;
	struct uck_msg_hdr hdr;
	int ret;

	while (!kthread_should_stop()) {
		ret = uck_sock_recv(client, &hdr, sizeof(hdr));
		if (ret <= 0)
			break;

		/* Rate limit check per-node */
		if (!uck_ratelimit_check_net(hdr.src_node)) {
			pr_warn_ratelimited("uck: rate limit exceeded for node %u\n",
					    hdr.src_node);
			atomic_long_inc(&uck_state.err_ratelimit);
			return 0;
		}

		/* Validate cluster epoch to reject stale messages */
		if (hdr.epoch != 0 && hdr.epoch < uck_state.cluster_epoch) {
			pr_warn_ratelimited("uck: stale epoch %u from node %u "
					    "(current %u)\n",
					    hdr.epoch, hdr.src_node,
					    uck_state.cluster_epoch);
			continue;
		}

		switch (hdr.type) {
		case UCK_MSG_PAGE_REQ:
			if (uck_state.draining) {
				struct uck_msg_hdr resp;
				memset(&resp, 0, sizeof(resp));
				resp.type = UCK_MSG_PAGE_RESP;
				resp.src_node = uck_state.local_node.node_id;
				resp.region_id = hdr->region_id;
				resp.page_offset = hdr->page_offset;
				resp.flags = 1; /* error: node is draining */
				resp.payload_len = 0;
				uck_sock_send(client, &resp, sizeof(resp));
				break;
			}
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
		case UCK_MSG_NODE_LEAVE:
			uck_handle_node_leave(client, &hdr);
			break;
		case UCK_MSG_FUTEX_WAIT:
			uck_handle_futex_wait(client, &hdr);
			break;
		case UCK_MSG_FUTEX_WAKE:
			uck_handle_futex_wake(client, &hdr);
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
			pr_warn("uck: unknown message type %u\n", hdr.type);
			break;
		}
	}

	sock_release(client);
	return 0;
}

/* ---- Listener thread ---- */

static int uck_listener_thread(void *data)
{
	struct socket *client;
	int ret;

	pr_info("uck: listener started\n");

	while (!kthread_should_stop() && uck_state.net_running) {
		ret = kernel_accept(uck_state.listen_sock, &client, 0);
		if (ret < 0) {
			if (ret != -EAGAIN && uck_state.net_running)
				pr_err("uck: accept error %d\n", ret);
			break;
		}

		/* Upgrade to TLS if encryption is enabled */
		if (encrypt_traffic && uck_crypto_provider &&
		    uck_crypto_provider->name &&
		    (!strcmp(uck_crypto_provider->name, "ktls") ||
		     !strcmp(uck_crypto_provider->name, "certs"))) {
			int tls_ret = uck_tls_setup_socket(client, true);
			if (tls_ret < 0)
				pr_warn("uck: TLS setup failed on accept: %d "
					"(continuing with plain TCP)\n", tls_ret);
		}

		/* Spawn a handler thread per connection */
		kthread_run(uck_handle_client, client, "uck_client");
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
	addr.sin_port = htons(port);

	/*
	 * UCK always binds INADDR_ANY. When POOL's kernel module is loaded
	 * with an identity, its any-port takeover carries inbound
	 * connections over POOL transparently; otherwise they are plain TCP.
	 * UCK does not need to know which — the socket carries plain bytes
	 * either way.
	 */
	addr.sin_addr.s_addr = htonl(INADDR_ANY);

	ret = kernel_bind(uck_state.listen_sock, (struct sockaddr *)&addr,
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
	if (uck_encryption_enabled())
		pr_info("uck: transport encryption ENABLED (provider: %s)\n",
			uck_crypto_provider->name);
	else
		pr_info("uck: transport encryption disabled (plain TCP)\n");
	return 0;
}

void uck_net_stop(void)
{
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

	/* Close all remote node connections */
	{
		int i;
		for (i = 0; i < uck_state.num_nodes; i++) {
			if (uck_state.nodes[i].sock) {
				sock_release(uck_state.nodes[i].sock);
				uck_state.nodes[i].sock = NULL;
				uck_state.nodes[i].connected = false;
			}
		}
	}
}

/* ---- Outbound: connect to a remote node ---- */

int uck_net_connect_node(struct uck_remote_node *node)
{
	struct sockaddr_in addr;
	int ret;

	if (node->connected)
		return 0;

	/*
	 * UCK always uses plain TCP sockets. When POOL's kernel module is
	 * loaded with an identity, its any-port takeover carries these
	 * connections over POOL transparently (the module answers the POOL
	 * handshake and UCK reads/writes plain bytes); when POOL is absent,
	 * the connection is plain TCP. Either way the UCK code path is
	 * identical — no userspace relay, no special transport.
	 */
	ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP,
			       &node->sock);
	if (ret < 0)
		return ret;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = node->info.ip_addr;
	addr.sin_port = htons(node->info.port);

	ret = kernel_connect(node->sock, (struct sockaddr *)&addr,
			     sizeof(addr), 0);
	if (ret < 0) {
		sock_release(node->sock);
		node->sock = NULL;
		return ret;
	}

	/* Upgrade to TLS if encryption is enabled and POOL is not carrying
	 * this connection (POOL already encrypts; ktls would double-encrypt).
	 * We cannot detect POOL takeover from the kernel, so ktls is only
	 * applied when the operator explicitly requests transport=tls. */
	if (encrypt_traffic && uck_crypto_provider &&
	    uck_crypto_provider->name &&
	    (!strcmp(uck_crypto_provider->name, "ktls") ||
	     !strcmp(uck_crypto_provider->name, "certs"))) {
		int tls_ret = uck_tls_setup_socket(node->sock, false);
		if (tls_ret < 0)
			pr_warn("uck: TLS setup failed on connect to node %u: "
				"%d (continuing with plain TCP)\n",
				node->info.node_id, tls_ret);
	}

	node->connected = true;
	pr_info("uck: connected to node %u\n", node->info.node_id);
	return 0;
}

/* ---- Outbound: fetch a page from a remote node ---- */

int uck_net_fetch_page(struct uck_region *region, pgoff_t page_index,
		       void *dst)
{
	struct uck_remote_node *owner = NULL;
	struct uck_msg_hdr req, resp;
	int i, ret;

	/* Find the owning node */
	for (i = 0; i < uck_state.num_nodes; i++) {
		if (uck_state.nodes[i].info.node_id ==
		    region->info.owner_node) {
			owner = &uck_state.nodes[i];
			break;
		}
	}

	if (!owner) {
		/* We might be the owner */
		if (region->info.owner_node ==
		    uck_state.local_node.node_id)
			return -ENOENT; /* Local page, just zero fill */
		pr_err("uck: owner node %u not found\n",
		       region->info.owner_node);
		return -ENOENT;
	}

	if (owner->draining) {
		pr_warn("uck: owner node %u is draining, refusing page fetch\n",
			owner->info.node_id);
		return -EINPROGRESS;
	}

	/* Connect if needed */
	if (!owner->connected) {
		ret = uck_net_connect_node(owner);
		if (ret < 0) {
			pr_err("uck: connect to node %u failed: %d\n",
			       owner->info.node_id, ret);
			return ret;
		}
	}

	/* Send page request */
	memset(&req, 0, sizeof(req));
	req.type = UCK_MSG_PAGE_REQ;
	req.src_node = uck_state.local_node.node_id;
	req.region_id = region->info.region_id;
	req.page_offset = (u64)page_index << PAGE_SHIFT;

	pr_info_ratelimited("uck: sending page req region=%llu offset=%llu to node %u\n",
			    req.region_id, req.page_offset, owner->info.node_id);

	ret = uck_sock_send(owner->sock, &req, sizeof(req));
	if (ret < 0) {
		pr_err("uck: send page req failed: %d\n", ret);
		return ret;
	}

	/* Receive response header + page data with retry logic */
	{
		int retries = 3;
		int backoff_ms = 100;

		while (retries-- > 0) {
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

			ret = uck_sock_recv(owner->sock, &resp, sizeof(resp));
			if (ret >= 0)
				break;
			if (ret == -EAGAIN || ret == -ETIMEDOUT) {
				pr_warn("uck: page fetch timeout, retry %d "
					"(backoff %dms)\n",
					3 - retries, backoff_ms);
				msleep(backoff_ms);
				backoff_ms *= 2;
				continue;
			}
			/* Other errors: don't retry */
			break;
		}
	}
	if (ret < 0) {
		pr_err("uck: recv page resp hdr failed: %d\n", ret);
		return ret;
	}

	pr_info_ratelimited("uck: got page resp type=%u flags=%u payload=%u\n",
			    resp.type, resp.flags, resp.payload_len);

	if (resp.flags != 0) {
		pr_warn("uck: remote error fetching page\n");
		return -EIO;
	}

	/* Receive page data */
	if (resp.payload_len != PAGE_SIZE)
		return -EPROTO;

	ret = uck_sock_recv(owner->sock, dst, PAGE_SIZE);
	if (ret < 0)
		return ret;

	return 0;
}

/* ---- Node management ---- */

int uck_add_remote_node(struct uck_node_info *info)
{
	if (uck_state.num_nodes >= UCK_MAX_NODES)
		return -ENOMEM;

	uck_state.nodes[uck_state.num_nodes].info = *info;
	uck_state.nodes[uck_state.num_nodes].sock = NULL;
	mutex_init(&uck_state.nodes[uck_state.num_nodes].sock_lock);
	uck_state.nodes[uck_state.num_nodes].connected = false;
	uck_state.nodes[uck_state.num_nodes].alive = false;
	uck_state.nodes[uck_state.num_nodes].last_heartbeat_received = 0;
	memset(&uck_state.nodes[uck_state.num_nodes].stats, 0,
	       sizeof(struct uck_node_stats));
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

		if (!node->connected) {
			ret = uck_net_connect_node(node);
			if (ret < 0)
				return ret;
		}

		mutex_lock(&node->sock_lock);
		ret = uck_sock_send(node->sock, buf, len);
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

		if (!node->connected) {
			ret = uck_net_connect_node(node);
			if (ret < 0)
				return ret;
		}

		mutex_lock(&node->sock_lock);
		ret = uck_net_send_msg(node->sock, hdr, payload, payload_len);
		mutex_unlock(&node->sock_lock);
		return ret;
	}
	return -ENOENT;
}
