// SPDX-License-Identifier: GPL-2.0
/*
 * uck_netd.c - Userspace authenticated & encrypted networking proxy daemon
 *
 * Moves peer-to-peer authentication and wire encryption out of the kernel
 * Trusted Computing Base (TCB).  Accepts authenticated UCKT connections
 * (HMAC-SHA256 handshake over a shared PSK), decrypts/encrypts traffic
 * using HMAC-SHA256 CTR stream cipher, and relays plaintext UCK protocol
 * frames to the local kernel listener (default 127.0.0.1:9999).
 *
 * Unauthenticated connections or invalid handshakes are rejected
 * immediately without forwarding any data to the kernel module.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <getopt.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>

#define UCK_NETD_LISTEN_DEFAULT  9998
#define UCK_NETD_BACKEND_DEFAULT 9999
#define UCK_NETD_MAX_CONNS       32
#define UCK_NETD_BUF_SIZE        8192
#define UCK_NETD_HS_LEN          44   /* "UCKT"(4) + nonce(8) + hmac(32) */
#define UCK_NETD_ACK_LEN         36   /* "UCKA"(4) + hmac(32) */

static volatile int running = 1;

/* ---- Self-contained SHA-256 & HMAC-SHA256 ---- */

struct sha256_ctx {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t  data[64];
	size_t   datalen;
};

static const uint32_t sha256_k[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static inline uint32_t rotr32(uint32_t x, uint32_t n)
{
	return (x >> n) | (x << (32 - n));
}

static void sha256_transform(struct sha256_ctx *ctx, const uint8_t data[64])
{
	uint32_t a, b, c, d, e, f, g, h, t1, t2, m[64];
	int i;

	for (i = 0; i < 16; i++) {
		m[i] = ((uint32_t)data[i * 4] << 24) |
		       ((uint32_t)data[i * 4 + 1] << 16) |
		       ((uint32_t)data[i * 4 + 2] << 8) |
		       ((uint32_t)data[i * 4 + 3]);
	}
	for (; i < 64; i++) {
		uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^
			      (m[i - 15] >> 3);
		uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^
			      (m[i - 2] >> 10);
		m[i] = m[i - 16] + s0 + m[i - 7] + s1;
	}

	a = ctx->state[0]; b = ctx->state[1];
	c = ctx->state[2]; d = ctx->state[3];
	e = ctx->state[4]; f = ctx->state[5];
	g = ctx->state[6]; h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);

		t1 = h + S1 + ch + sha256_k[i] + m[i];
		t2 = S0 + maj;
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}

	ctx->state[0] += a; ctx->state[1] += b;
	ctx->state[2] += c; ctx->state[3] += d;
	ctx->state[4] += e; ctx->state[5] += f;
	ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(struct sha256_ctx *ctx)
{
	ctx->datalen = 0;
	ctx->bitlen = 0;
	ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
	ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
	ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
	ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(struct sha256_ctx *ctx, const uint8_t *data, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		ctx->data[ctx->datalen++] = data[i];
		if (ctx->datalen == 64) {
			sha256_transform(ctx, ctx->data);
			ctx->bitlen += 512;
			ctx->datalen = 0;
		}
	}
}

static void sha256_final(struct sha256_ctx *ctx, uint8_t hash[32])
{
	size_t i = ctx->datalen;

	if (ctx->datalen < 56) {
		ctx->data[i++] = 0x80;
		while (i < 56)
			ctx->data[i++] = 0x00;
	} else {
		ctx->data[i++] = 0x80;
		while (i < 64)
			ctx->data[i++] = 0x00;
		sha256_transform(ctx, ctx->data);
		memset(ctx->data, 0, 56);
	}

	ctx->bitlen += ctx->datalen * 8;
	for (i = 0; i < 8; i++)
		ctx->data[63 - i] = (uint8_t)(ctx->bitlen >> (i * 8));
	sha256_transform(ctx, ctx->data);

	for (i = 0; i < 8; i++) {
		hash[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
		hash[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
		hash[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
		hash[i * 4 + 3] = (uint8_t)(ctx->state[i]);
	}
}

static void hmac_sha256(const uint8_t *key, size_t keylen,
			const uint8_t *msg, size_t msglen, uint8_t out[32])
{
	struct sha256_ctx ctx;
	uint8_t k_pad[64];
	uint8_t ihash[32];
	size_t i;

	memset(k_pad, 0, sizeof(k_pad));
	if (keylen > 64) {
		sha256_init(&ctx);
		sha256_update(&ctx, key, keylen);
		sha256_final(&ctx, k_pad);
	} else {
		memcpy(k_pad, key, keylen);
	}

	for (i = 0; i < 64; i++)
		k_pad[i] ^= 0x36;
	sha256_init(&ctx);
	sha256_update(&ctx, k_pad, 64);
	sha256_update(&ctx, msg, msglen);
	sha256_final(&ctx, ihash);

	for (i = 0; i < 64; i++)
		k_pad[i] ^= (0x36 ^ 0x5c);
	sha256_init(&ctx);
	sha256_update(&ctx, k_pad, 64);
	sha256_update(&ctx, ihash, 32);
	sha256_final(&ctx, out);
}

static int const_time_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t diff = 0;
	size_t i;

	for (i = 0; i < len; i++)
		diff |= a[i] ^ b[i];
	return diff == 0;
}

/* ---- Stream cipher for authenticated tunnel ---- */

struct stream_ctx {
	uint8_t  key[64];
	size_t   keylen;
	uint8_t  nonce[8];
	char     dir[3];
	uint64_t offset;
	uint8_t  block[32];
	uint64_t cached_blk;
	int      has_cached;
};

static void stream_init(struct stream_ctx *sc, const char *psk,
			const uint8_t nonce[8], const char dir[3])
{
	size_t plen = strlen(psk);

	if (plen > sizeof(sc->key))
		plen = sizeof(sc->key);
	memcpy(sc->key, psk, plen);
	sc->keylen = plen;
	memcpy(sc->nonce, nonce, 8);
	memcpy(sc->dir, dir, 3);
	sc->offset = 0;
	sc->cached_blk = 0;
	sc->has_cached = 0;
}

static void stream_xor(struct stream_ctx *sc, uint8_t *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		uint64_t blk = sc->offset >> 5;
		size_t boff = (size_t)(sc->offset & 31);

		if (!sc->has_cached || sc->cached_blk != blk) {
			uint8_t ctr_in[19];
			int k;

			memcpy(ctr_in, sc->nonce, 8);
			memcpy(ctr_in + 8, sc->dir, 3);
			for (k = 0; k < 8; k++)
				ctr_in[11 + k] = (uint8_t)(blk >> (k * 8));
			hmac_sha256(sc->key, sc->keylen, ctr_in,
				    sizeof(ctr_in), sc->block);
			sc->cached_blk = blk;
			sc->has_cached = 1;
		}
		buf[i] ^= sc->block[boff];
		sc->offset++;
	}
}

/* ---- Proxy session state ---- */

struct proxy_conn {
	int active;
	int peer_fd;
	int backend_fd;
	struct stream_ctx c2s;
	struct stream_ctx s2c;
};

static struct proxy_conn conns[UCK_NETD_MAX_CONNS];
static const char *psk_secret = "uck-default-secret-change-me";
static char backend_host[64] = "127.0.0.1";
static int backend_port = UCK_NETD_BACKEND_DEFAULT;

static void sighandler(int sig)
{
	(void)sig;
	running = 0;
}

static int send_all(int fd, const void *buf, size_t len)
{
	size_t sent = 0;

	while (sent < len) {
		ssize_t n = send(fd, (const char *)buf + sent, len - sent,
				 MSG_NOSIGNAL);
		if (n <= 0)
			return -1;
		sent += (size_t)n;
	}
	return 0;
}

static int recv_exact_timeout(int fd, void *buf, size_t len, int sec)
{
	struct timeval tv = { .tv_sec = sec, .tv_usec = 0 };
	size_t rcvd = 0;

	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	while (rcvd < len) {
		ssize_t n = recv(fd, (char *)buf + rcvd, len - rcvd, 0);
		if (n <= 0)
			return -1;
		rcvd += (size_t)n;
	}
	tv.tv_sec = 0;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	return 0;
}

static int connect_backend(void)
{
	struct sockaddr_in addr;
	int fd;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(backend_port);
	if (inet_pton(AF_INET, backend_host, &addr.sin_addr) <= 0) {
		close(fd);
		return -1;
	}
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int authenticate_and_open(int peer_fd, struct proxy_conn *pc)
{
	uint8_t hs[UCK_NETD_HS_LEN];
	uint8_t expected[32];
	uint8_t ack[UCK_NETD_ACK_LEN];
	uint8_t ack_in[12];
	int bfd;

	if (recv_exact_timeout(peer_fd, hs, sizeof(hs), 2) < 0) {
		fprintf(stderr, "uck_netd: rejected unauthenticated connection (short/timeout)\n");
		return -1;
	}

	if (memcmp(hs, "UCKT", 4) != 0) {
		fprintf(stderr, "uck_netd: rejected unauthenticated connection (bad magic)\n");
		return -1;
	}

	hmac_sha256((const uint8_t *)psk_secret, strlen(psk_secret),
		    hs, 12, expected);
	if (!const_time_eq(hs + 12, expected, 32)) {
		fprintf(stderr, "uck_netd: rejected connection (HMAC mismatch)\n");
		return -1;
	}

	bfd = connect_backend();
	if (bfd < 0) {
		perror("uck_netd: connect backend");
		return -1;
	}

	memcpy(ack, "UCKA", 4);
	memcpy(ack_in, "UCKA", 4);
	memcpy(ack_in + 4, hs + 4, 8);
	hmac_sha256((const uint8_t *)psk_secret, strlen(psk_secret),
		    ack_in, sizeof(ack_in), ack + 4);
	if (send_all(peer_fd, ack, sizeof(ack)) < 0) {
		close(bfd);
		return -1;
	}

	pc->active = 1;
	pc->peer_fd = peer_fd;
	pc->backend_fd = bfd;
	stream_init(&pc->c2s, psk_secret, hs + 4, "C2S");
	stream_init(&pc->s2c, psk_secret, hs + 4, "S2C");
	return 0;
}

static int uck_netd_listen(int port)
{
	int fd, opt = 1;
	struct sockaddr_in addr;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("socket");
		return -1;
	}
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons(port);

	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("bind");
		close(fd);
		return -1;
	}
	if (listen(fd, UCK_NETD_MAX_CONNS) < 0) {
		perror("listen");
		close(fd);
		return -1;
	}
	return fd;
}

static void close_conn(struct proxy_conn *pc)
{
	if (!pc->active)
		return;
	close(pc->peer_fd);
	close(pc->backend_fd);
	pc->active = 0;
	pc->peer_fd = -1;
	pc->backend_fd = -1;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  --listen PORT        Proxy listen port (default %d)\n"
		"  --backend HOST:PORT  Kernel listener target (default 127.0.0.1:%d)\n"
		"  --psk SECRET         Pre-shared HMAC/encryption key\n"
		"  --daemon             Run in background\n",
		prog, UCK_NETD_LISTEN_DEFAULT, UCK_NETD_BACKEND_DEFAULT);
}

int main(int argc, char *argv[])
{
	int listen_port = UCK_NETD_LISTEN_DEFAULT;
	int daemon_mode = 0;
	int listen_fd, opt;

	static struct option long_opts[] = {
		{"listen",  required_argument, 0, 'l'},
		{"backend", required_argument, 0, 'b'},
		{"psk",     required_argument, 0, 'k'},
		{"daemon",  no_argument,       0, 'd'},
		{"help",    no_argument,       0, 'h'},
		{0, 0, 0, 0}
	};

	while ((opt = getopt_long(argc, argv, "l:b:k:dh",
				  long_opts, NULL)) != -1) {
		switch (opt) {
		case 'l':
			/* htons() truncates to __u16: reject values that
			 * would silently wrap (e.g. 70000 -> 4464). */
			listen_port = atoi(optarg);
			if (listen_port < 1 || listen_port > 65535) {
				fprintf(stderr, "uck_netd: invalid listen port\n");
				return 1;
			}
			break;
		case 'b': {
			char host[64];
			int port;
			if (sscanf(optarg, "%63[^:]:%d", host, &port) == 2) {
				if (port < 1 || port > 65535) {
					fprintf(stderr, "uck_netd: invalid backend port\n");
					return 1;
				}
				snprintf(backend_host, sizeof(backend_host),
					 "%s", host);
				backend_port = port;
			}
			break;
		}
		case 'k':
			psk_secret = optarg;
			break;
		case 'd':
			daemon_mode = 1;
			break;
		case 'h':
		default:
			usage(argv[0]);
			return (opt == 'h') ? 0 : 1;
		}
	}

	signal(SIGINT, sighandler);
	signal(SIGTERM, sighandler);
	signal(SIGPIPE, SIG_IGN);

	listen_fd = uck_netd_listen(listen_port);
	if (listen_fd < 0) {
		fprintf(stderr, "uck_netd: failed to listen on port %d\n",
			listen_port);
		return 1;
	}

	printf("uck_netd: listening on port %d -> backend %s:%d\n",
	       listen_port, backend_host, backend_port);
	fflush(stdout);

	if (daemon_mode) {
		if (daemon(0, 0) < 0) {
			perror("daemon");
			close(listen_fd);
			return 1;
		}
	}

	memset(conns, 0, sizeof(conns));

	while (running) {
		struct pollfd fds[1 + UCK_NETD_MAX_CONNS * 2];
		int idx_map[1 + UCK_NETD_MAX_CONNS * 2];
		int is_peer[1 + UCK_NETD_MAX_CONNS * 2];
		int nfds = 0;
		int i, ret;

		fds[nfds].fd = listen_fd;
		fds[nfds].events = POLLIN;
		idx_map[nfds] = -1;
		is_peer[nfds] = 0;
		nfds++;

		for (i = 0; i < UCK_NETD_MAX_CONNS; i++) {
			if (!conns[i].active)
				continue;
			fds[nfds].fd = conns[i].peer_fd;
			fds[nfds].events = POLLIN;
			idx_map[nfds] = i;
			is_peer[nfds] = 1;
			nfds++;

			fds[nfds].fd = conns[i].backend_fd;
			fds[nfds].events = POLLIN;
			idx_map[nfds] = i;
			is_peer[nfds] = 0;
			nfds++;
		}

		ret = poll(fds, nfds, 1000);
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}

		if (fds[0].revents & POLLIN) {
			struct sockaddr_in peer_addr;
			socklen_t peer_len = sizeof(peer_addr);
			int pfd = accept(listen_fd,
					 (struct sockaddr *)&peer_addr,
					 &peer_len);
			if (pfd >= 0) {
				int slot = -1;
				for (i = 0; i < UCK_NETD_MAX_CONNS; i++) {
					if (!conns[i].active) {
						slot = i;
						break;
					}
				}
				if (slot < 0 ||
				    authenticate_and_open(pfd, &conns[slot]) < 0) {
					close(pfd);
				}
			}
		}

		for (i = 1; i < nfds; i++) {
			struct proxy_conn *pc = &conns[idx_map[i]];
			uint8_t buf[UCK_NETD_BUF_SIZE];
			ssize_t n;

			if (!pc->active)
				continue;

			if (fds[i].revents & POLLIN) {
				n = recv(fds[i].fd, buf, sizeof(buf), 0);
				if (n <= 0) {
					close_conn(pc);
					continue;
				}
				if (is_peer[i]) {
					stream_xor(&pc->c2s, buf, (size_t)n);
					if (send_all(pc->backend_fd, buf,
						     (size_t)n) < 0)
						close_conn(pc);
				} else {
					stream_xor(&pc->s2c, buf, (size_t)n);
					if (send_all(pc->peer_fd, buf,
						     (size_t)n) < 0)
						close_conn(pc);
				}
			} else if (fds[i].revents & (POLLHUP | POLLERR | POLLNVAL)) {
				close_conn(pc);
			}
		}
	}

	for (int i = 0; i < UCK_NETD_MAX_CONNS; i++)
		close_conn(&conns[i]);
	close(listen_fd);
	return 0;
}
