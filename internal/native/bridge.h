/*
 * C bridge between Go and the FreeBSD wg(4) ioctl interface
 * (SIOCSWG / SIOCGWG with a packed libnv nvlist, SIOCSTUNFIB / SIOCGTUNFIB).
 *
 * Every function opens its own datagram socket and closes it before
 * returning; there is no shared state. All functions return 0 or an errno.
 */
#ifndef WGB_BRIDGE_H
#define WGB_BRIDGE_H

#include <sys/types.h>
#include <sys/socket.h>
#include <stddef.h>
#include <stdint.h>

struct wgb_aip {
	int family; /* AF_INET or AF_INET6 */
	uint8_t addr[16];
	uint8_t cidr;
	int remove;
};

struct wgb_peer {
	uint8_t pubkey[32];
	int remove;
	int has_psk;
	uint8_t psk[32];
	int has_endpoint;
	struct sockaddr_storage endpoint;
	int has_keepalive;
	uint16_t keepalive;
	int replace_aips;
	struct wgb_aip *aips;
	size_t naips;
	uint64_t hs_sec, hs_nsec, rx, tx; /* get only */
};

struct wgb_device {
	int has_privkey;
	uint8_t privkey[32];
	int has_pubkey;
	uint8_t pubkey[32]; /* get only */
	int has_port;
	uint16_t port;
	int has_cookie;
	uint32_t cookie;
	int replace_peers;
	struct wgb_peer *peers;
	size_t npeers;
};

int wgb_set(const char *ifname, const struct wgb_device *d);
/*
 * Reads the configuration of ifname. With with_secrets == 0 the private and
 * preshared keys are validated but never copied into *out (has_privkey and
 * every has_psk stay 0), so callers that only monitor never hold them.
 */
int wgb_get(const char *ifname, int with_secrets, struct wgb_device **out);
/* Unpacks and validates a SIOCGWG reply (used by wgb_get; exposed for tests).
 * Malformed replies yield EBADMSG. */
int wgb_decode(const void *buf, size_t len, int with_secrets,
    struct wgb_device **out);
/* SIOCGWG size probe only (wgd_size == 0): nothing is copied out. Returns 0
 * for a wg(4) interface, otherwise the kernel's errno. */
int wgb_probe(const char *ifname);
/* Zeroes all key material, then frees d, its peers and their aips. d, its
 * peers array and each aips array must come from malloc/calloc. */
void wgb_free(struct wgb_device *d);
int wgb_set_tunfib(const char *ifname, int fib);
int wgb_get_tunfib(const char *ifname, int *fib);

#endif /* WGB_BRIDGE_H */
