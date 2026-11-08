//go:build freebsd

/*
 * wg(4) ioctl bridge. Key names, types and the SIOCGWG size protocol follow
 * sys/dev/wg/if_wg.c (wgc_set, wg_peer_add, wgc_get).
 *
 * Secrets: every buffer and nvlist value that held a private or preshared
 * key is explicit_bzero'd before it is freed, on success and error paths.
 * wgb_get without with_secrets never copies keys into the returned struct.
 */
#include <sys/types.h>
#include <sys/cnv.h>
#include <sys/ioctl.h>
#include <sys/nv.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>

#include <net/if.h>
#include <netinet/in.h>
#include <dev/wg/if_wg.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "bridge.h"

#define WGB_GET_TRIES 8

/* Matches struct wg_timespec64 in if_wg.c. */
struct wgb_ts64 {
	uint64_t sec;
	uint64_t nsec;
};

static int
wgb_socket(int *fdp)
{
	static const int fams[] = { AF_INET, AF_INET6, AF_LOCAL };
	size_t i;
	int s;

	for (i = 0; i < sizeof(fams) / sizeof(fams[0]); i++) {
		s = socket(fams[i], SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (s >= 0) {
			*fdp = s;
			return (0);
		}
		if (errno != EAFNOSUPPORT)
			return (errno);
	}
	return (EAFNOSUPPORT);
}

static int
wgb_ioctl(unsigned long cmd, void *arg)
{
	int s, err;

	if ((err = wgb_socket(&s)) != 0)
		return (err);
	err = ioctl(s, cmd, arg) == -1 ? errno : 0;
	close(s);
	return (err);
}

static int
wgb_check_name(const char *ifname)
{
	if (ifname == NULL || ifname[0] == '\0')
		return (EINVAL);
	if (strnlen(ifname, IFNAMSIZ) >= IFNAMSIZ)
		return (ENAMETOOLONG);
	return (0);
}

/*
 * Zero every binary value inside nvl, recursively, before nvlist_destroy:
 * libnv frees values without zeroing them. Iterates by cookie (nvlist_next /
 * cnvlist_*), which unlike nvlist_get_* is valid on an nvlist in error state.
 */
static void
wgb_scrub(const nvlist_t *nvl)
{
	const nvlist_t *const *arr;
	const void *p;
	void *cookie = NULL;
	size_t i, n;
	int type;

	if (nvl == NULL)
		return;
	while (nvlist_next(nvl, &type, &cookie) != NULL) {
		switch (type) {
		case NV_TYPE_BINARY:
			p = cnvlist_get_binary(cookie, &n);
			if (p != NULL)
				explicit_bzero((void *)(uintptr_t)p, n);
			break;
		case NV_TYPE_NVLIST:
			wgb_scrub(cnvlist_get_nvlist(cookie));
			break;
		case NV_TYPE_NVLIST_ARRAY:
			arr = cnvlist_get_nvlist_array(cookie, &n);
			for (i = 0; i < n; i++)
				wgb_scrub(arr[i]);
			break;
		}
	}
}

static void
wgb_destroy_nvl(nvlist_t *nvl)
{
	if (nvl == NULL)
		return;
	wgb_scrub(nvl);
	nvlist_destroy(nvl);
}

/* ---- set ---------------------------------------------------------------- */

static nvlist_t *
wgb_build_aip(const struct wgb_aip *a, int *errp)
{
	nvlist_t *nvl;

	if ((a->family == AF_INET && a->cidr > 32) ||
	    (a->family == AF_INET6 && a->cidr > 128) ||
	    (a->family != AF_INET && a->family != AF_INET6)) {
		*errp = EINVAL;
		return (NULL);
	}
	if ((nvl = nvlist_create(0)) == NULL) {
		*errp = ENOMEM;
		return (NULL);
	}
	nvlist_add_number(nvl, "cidr", a->cidr);
	if (a->family == AF_INET)
		nvlist_add_binary(nvl, "ipv4", a->addr, sizeof(struct in_addr));
	else
		nvlist_add_binary(nvl, "ipv6", a->addr, sizeof(struct in6_addr));
	if (a->remove)
		nvlist_add_number(nvl, "flags", WGALLOWEDIP_REMOVE_ME);
	if ((*errp = nvlist_error(nvl)) != 0) {
		nvlist_destroy(nvl);
		return (NULL);
	}
	return (nvl);
}

/*
 * Moves n built child nvlists into parent under key. Children are built
 * error-free (checked by their builders), so the only failure is an
 * allocation failure inside libnv, which leaves parent in error state.
 */
static int
wgb_build_array(nvlist_t *parent, const char *key, size_t n,
    nvlist_t *(*build)(const void *, size_t, int *), const void *src)
{
	nvlist_t **arr;
	size_t i;
	int err = 0;

	if ((arr = calloc(n, sizeof(*arr))) == NULL)
		return (ENOMEM);
	for (i = 0; i < n; i++) {
		if ((arr[i] = build(src, i, &err)) == NULL) {
			while (i > 0)
				wgb_destroy_nvl(arr[--i]);
			free(arr);
			return (err);
		}
	}
	/* Takes ownership of arr and its elements. */
	nvlist_move_nvlist_array(parent, key, arr, n);
	return (nvlist_error(parent));
}

static nvlist_t *
wgb_build_aip_at(const void *src, size_t i, int *errp)
{
	return (wgb_build_aip(&((const struct wgb_aip *)src)[i], errp));
}

static nvlist_t *
wgb_build_peer(const struct wgb_peer *p, int *errp)
{
	nvlist_t *nvl;
	size_t eplen;

	if (p->has_endpoint) {
		switch (p->endpoint.ss_family) {
		case AF_INET:
			eplen = sizeof(struct sockaddr_in);
			break;
		case AF_INET6:
			eplen = sizeof(struct sockaddr_in6);
			break;
		default:
			*errp = EINVAL;
			return (NULL);
		}
	}
	if ((nvl = nvlist_create(0)) == NULL) {
		*errp = ENOMEM;
		return (NULL);
	}
	nvlist_add_binary(nvl, "public-key", p->pubkey, WG_KEY_SIZE);
	if (p->remove)
		nvlist_add_bool(nvl, "remove", true);
	if (p->replace_aips)
		nvlist_add_bool(nvl, "replace-allowedips", true);
	if (p->has_psk)
		nvlist_add_binary(nvl, "preshared-key", p->psk, WG_KEY_SIZE);
	if (p->has_endpoint)
		nvlist_add_binary(nvl, "endpoint", &p->endpoint, eplen);
	if (p->has_keepalive)
		nvlist_add_number(nvl, "persistent-keepalive-interval",
		    p->keepalive);
	if ((*errp = nvlist_error(nvl)) == 0 && p->naips > 0)
		*errp = wgb_build_array(nvl, "allowed-ips", p->naips,
		    wgb_build_aip_at, p->aips);
	if (*errp != 0) {
		wgb_destroy_nvl(nvl);
		return (NULL);
	}
	return (nvl);
}

static nvlist_t *
wgb_build_peer_at(const void *src, size_t i, int *errp)
{
	return (wgb_build_peer(&((const struct wgb_peer *)src)[i], errp));
}

static int
wgb_build_device(const struct wgb_device *d, nvlist_t **out)
{
	nvlist_t *nvl;
	int err;

	if ((nvl = nvlist_create(0)) == NULL)
		return (ENOMEM);
	if (d->replace_peers)
		nvlist_add_bool(nvl, "replace-peers", true);
	if (d->has_privkey)
		nvlist_add_binary(nvl, "private-key", d->privkey, WG_KEY_SIZE);
	if (d->has_port)
		nvlist_add_number(nvl, "listen-port", d->port);
	if (d->has_cookie)
		nvlist_add_number(nvl, "user-cookie", d->cookie);
	if ((err = nvlist_error(nvl)) == 0 && d->npeers > 0)
		err = wgb_build_array(nvl, "peers", d->npeers,
		    wgb_build_peer_at, d->peers);
	if (err != 0) {
		wgb_destroy_nvl(nvl);
		return (err);
	}
	*out = nvl;
	return (0);
}

int
wgb_set(const char *ifname, const struct wgb_device *d)
{
	struct wg_data_io wgd;
	nvlist_t *nvl = NULL;
	void *packed;
	size_t size;
	int err;

	if ((err = wgb_check_name(ifname)) != 0)
		return (err);
	if (d == NULL)
		return (EINVAL);
	if ((err = wgb_build_device(d, &nvl)) != 0)
		return (err);
	errno = 0;
	packed = nvlist_pack(nvl, &size);
	err = packed == NULL ? (errno != 0 ? errno : ENOMEM) : 0;
	wgb_destroy_nvl(nvl);
	if (err != 0)
		return (err);

	memset(&wgd, 0, sizeof(wgd));
	strlcpy(wgd.wgd_name, ifname, sizeof(wgd.wgd_name));
	wgd.wgd_data = packed;
	wgd.wgd_size = size;
	err = wgb_ioctl(SIOCSWG, &wgd);

	explicit_bzero(packed, size);
	free(packed);
	return (err);
}

/* ---- get ---------------------------------------------------------------- */

/* A key present with the wrong type is a malformed reply. */
#define WGB_WRONG_TYPE(nvl, key, type) \
	(nvlist_exists((nvl), (key)) && !nvlist_exists_##type((nvl), (key)))

/*
 * Validates the key-sized binary value key and, if dst is not NULL, copies it
 * to dst and sets *has. With dst == NULL (secrets not wanted) the value is
 * only validated and *has is left alone.
 */
static int
wgb_get_key(const nvlist_t *nvl, const char *key, uint8_t dst[32], int *has)
{
	const void *p;
	size_t n;

	if (WGB_WRONG_TYPE(nvl, key, binary))
		return (EBADMSG);
	if (!nvlist_exists_binary(nvl, key))
		return (0);
	p = nvlist_get_binary(nvl, key, &n);
	if (n != WG_KEY_SIZE)
		return (EBADMSG);
	if (dst == NULL)
		return (0);
	memcpy(dst, p, WG_KEY_SIZE);
	if (has != NULL)
		*has = 1;
	return (0);
}

static int
wgb_get_number(const nvlist_t *nvl, const char *key, uint64_t max,
    uint64_t *dst, int *has)
{
	uint64_t v;

	if (WGB_WRONG_TYPE(nvl, key, number))
		return (EBADMSG);
	if (!nvlist_exists_number(nvl, key))
		return (0);
	v = nvlist_get_number(nvl, key);
	if (v > max)
		return (EBADMSG);
	*dst = v;
	if (has != NULL)
		*has = 1;
	return (0);
}

static int
wgb_parse_aip(const nvlist_t *nvl, struct wgb_aip *a)
{
	const void *p;
	uint64_t cidr = 0;
	size_t n;
	int has_cidr = 0, err;

	if (WGB_WRONG_TYPE(nvl, "ipv4", binary) ||
	    WGB_WRONG_TYPE(nvl, "ipv6", binary))
		return (EBADMSG);
	if ((err = wgb_get_number(nvl, "cidr", 128, &cidr, &has_cidr)) != 0)
		return (err);
	if (!has_cidr)
		return (EBADMSG);
	if (nvlist_exists_binary(nvl, "ipv4")) {
		p = nvlist_get_binary(nvl, "ipv4", &n);
		if (n != sizeof(struct in_addr) || cidr > 32)
			return (EBADMSG);
		a->family = AF_INET;
	} else if (nvlist_exists_binary(nvl, "ipv6")) {
		p = nvlist_get_binary(nvl, "ipv6", &n);
		if (n != sizeof(struct in6_addr))
			return (EBADMSG);
		a->family = AF_INET6;
	} else
		return (EBADMSG);
	memcpy(a->addr, p, n);
	a->cidr = (uint8_t)cidr;
	return (0);
}

static int
wgb_parse_peer(const nvlist_t *nvl, int with_secrets, struct wgb_peer *p)
{
	const nvlist_t *const *aips;
	const struct sockaddr *sa;
	struct wgb_ts64 ts;
	const void *v;
	uint64_t num;
	size_t i, n;
	int has_pub = 0, err;

	if ((err = wgb_get_key(nvl, "public-key", p->pubkey, &has_pub)) != 0)
		return (err);
	if (!has_pub)
		return (EBADMSG);
	if ((err = wgb_get_key(nvl, "preshared-key",
	    with_secrets ? p->psk : NULL, &p->has_psk)) != 0)
		return (err);

	if (WGB_WRONG_TYPE(nvl, "endpoint", binary))
		return (EBADMSG);
	if (nvlist_exists_binary(nvl, "endpoint")) {
		sa = nvlist_get_binary(nvl, "endpoint", &n);
		if (n < offsetof(struct sockaddr, sa_data) ||
		    n > sizeof(p->endpoint))
			return (EBADMSG);
		switch (sa->sa_family) {
		case AF_INET:
			if (n != sizeof(struct sockaddr_in))
				return (EBADMSG);
			break;
		case AF_INET6:
			if (n != sizeof(struct sockaddr_in6))
				return (EBADMSG);
			break;
		default:
			/* wg(4) only stores IPv4/IPv6 endpoints. */
			return (EBADMSG);
		}
		memcpy(&p->endpoint, sa, n);
		p->has_endpoint = 1;
	}

	if (WGB_WRONG_TYPE(nvl, "last-handshake-time", binary))
		return (EBADMSG);
	if (nvlist_exists_binary(nvl, "last-handshake-time")) {
		v = nvlist_get_binary(nvl, "last-handshake-time", &n);
		if (n != sizeof(ts))
			return (EBADMSG);
		memcpy(&ts, v, sizeof(ts));
		p->hs_sec = ts.sec;
		p->hs_nsec = ts.nsec;
	}

	num = 0;
	if ((err = wgb_get_number(nvl, "persistent-keepalive-interval",
	    UINT16_MAX, &num, &p->has_keepalive)) != 0)
		return (err);
	p->keepalive = (uint16_t)num;
	if ((err = wgb_get_number(nvl, "rx-bytes", UINT64_MAX, &p->rx,
	    NULL)) != 0)
		return (err);
	if ((err = wgb_get_number(nvl, "tx-bytes", UINT64_MAX, &p->tx,
	    NULL)) != 0)
		return (err);

	if (WGB_WRONG_TYPE(nvl, "allowed-ips", nvlist_array))
		return (EBADMSG);
	if (nvlist_exists_nvlist_array(nvl, "allowed-ips")) {
		aips = nvlist_get_nvlist_array(nvl, "allowed-ips", &n);
		if ((p->aips = calloc(n, sizeof(*p->aips))) == NULL)
			return (ENOMEM);
		p->naips = n;
		for (i = 0; i < n; i++)
			if ((err = wgb_parse_aip(aips[i], &p->aips[i])) != 0)
				return (err);
	}
	return (0);
}

static int
wgb_parse_device(const nvlist_t *nvl, int with_secrets, struct wgb_device *d)
{
	const nvlist_t *const *peers;
	uint64_t num;
	size_t i, n;
	int err;

	num = 0;
	if ((err = wgb_get_number(nvl, "listen-port", UINT16_MAX, &num,
	    &d->has_port)) != 0)
		return (err);
	d->port = (uint16_t)num;
	num = 0;
	if ((err = wgb_get_number(nvl, "user-cookie", UINT32_MAX, &num,
	    &d->has_cookie)) != 0)
		return (err);
	d->cookie = (uint32_t)num;
	if ((err = wgb_get_key(nvl, "public-key", d->pubkey,
	    &d->has_pubkey)) != 0)
		return (err);
	if ((err = wgb_get_key(nvl, "private-key",
	    with_secrets ? d->privkey : NULL, &d->has_privkey)) != 0)
		return (err);

	if (WGB_WRONG_TYPE(nvl, "peers", nvlist_array))
		return (EBADMSG);
	if (nvlist_exists_nvlist_array(nvl, "peers")) {
		peers = nvlist_get_nvlist_array(nvl, "peers", &n);
		if ((d->peers = calloc(n, sizeof(*d->peers))) == NULL)
			return (ENOMEM);
		d->npeers = n;
		for (i = 0; i < n; i++)
			if ((err = wgb_parse_peer(peers[i], with_secrets,
			    &d->peers[i])) != 0)
				return (err);
	}
	return (0);
}

int
wgb_get(const char *ifname, int with_secrets, struct wgb_device **out)
{
	struct wg_data_io wgd;
	void *buf = NULL;
	size_t size = 0;
	int err, s, tries;

	if (out == NULL)
		return (EINVAL);
	*out = NULL;
	if ((err = wgb_check_name(ifname)) != 0)
		return (err);
	if ((err = wgb_socket(&s)) != 0)
		return (err);

	memset(&wgd, 0, sizeof(wgd));
	strlcpy(wgd.wgd_name, ifname, sizeof(wgd.wgd_name));
	for (tries = 0;; tries++) {
		/* Size probe: wgd_size == 0 makes the kernel report the size. */
		wgd.wgd_data = NULL;
		wgd.wgd_size = 0;
		if (ioctl(s, SIOCGWG, &wgd) == -1) {
			err = errno;
			break;
		}
		if (tries >= WGB_GET_TRIES) {
			err = ENOSPC;
			break;
		}
		size = wgd.wgd_size;
		if (size == 0) {
			err = EBADMSG;
			break;
		}
		/*
		 * After an ENOSPC the config is growing under us: leave 2x
		 * headroom so a concurrent writer cannot starve the reader.
		 */
		if (tries > 0) {
			if (size > SIZE_MAX / 2) {
				err = ENOMEM;
				break;
			}
			size *= 2;
		}
		if ((buf = malloc(size)) == NULL) {
			err = ENOMEM;
			break;
		}
		wgd.wgd_data = buf;
		wgd.wgd_size = size;
		if (ioctl(s, SIOCGWG, &wgd) == 0) {
			err = 0;
			break;
		}
		err = errno;
		explicit_bzero(buf, size);
		free(buf);
		buf = NULL;
		if (err != ENOSPC)
			break;
		/* The config grew between probe and fetch: probe again. */
	}
	close(s);
	if (err != 0)
		return (err);

	/* The kernel sets wgd_size to the bytes actually copied out. */
	err = wgd.wgd_size <= size ?
	    wgb_decode(buf, wgd.wgd_size, with_secrets, out) : EBADMSG;
	explicit_bzero(buf, size);
	free(buf);
	return (err);
}

int
wgb_decode(const void *buf, size_t len, int with_secrets,
    struct wgb_device **out)
{
	struct wgb_device *d;
	nvlist_t *nvl;
	int err;

	if (out == NULL)
		return (EINVAL);
	*out = NULL;
	if (buf == NULL || len == 0 ||
	    (nvl = nvlist_unpack(buf, len, 0)) == NULL)
		return (EBADMSG);
	if ((d = calloc(1, sizeof(*d))) == NULL) {
		wgb_destroy_nvl(nvl);
		return (ENOMEM);
	}
	err = wgb_parse_device(nvl, with_secrets, d);
	wgb_destroy_nvl(nvl);
	if (err != 0) {
		wgb_free(d);
		return (err);
	}
	*out = d;
	return (0);
}

int
wgb_probe(const char *ifname)
{
	struct wg_data_io wgd;
	int err;

	if ((err = wgb_check_name(ifname)) != 0)
		return (err);
	memset(&wgd, 0, sizeof(wgd));
	strlcpy(wgd.wgd_name, ifname, sizeof(wgd.wgd_name));
	/* wgd_size == 0: the kernel only reports the size, no data is copied. */
	return (wgb_ioctl(SIOCGWG, &wgd));
}

void
wgb_free(struct wgb_device *d)
{
	size_t i;

	if (d == NULL)
		return;
	if (d->peers != NULL) {
		for (i = 0; i < d->npeers; i++)
			free(d->peers[i].aips);
		explicit_bzero(d->peers, d->npeers * sizeof(*d->peers));
		free(d->peers);
	}
	explicit_bzero(d, sizeof(*d));
	free(d);
}

/* ---- tunnel FIB --------------------------------------------------------- */

int
wgb_set_tunfib(const char *ifname, int fib)
{
	struct ifreq ifr;
	size_t len;
	int err, nfibs;

	if ((err = wgb_check_name(ifname)) != 0)
		return (err);
	/*
	 * The kernel validates the FIB only via SO_SETFIB on the tunnel's UDP
	 * sockets, which exist only while the interface is up; a down
	 * interface would silently store an invalid FIB and fail later at up.
	 * So check the bound (net.fibs) here, but only for euid 0: the kernel
	 * checks privilege first, and an unprivileged caller must get its EPERM
	 * (or ENXIO), not this EINVAL. Jailed root without the FIB privilege
	 * passes this check and still gets EINVAL for an out-of-range FIB, which
	 * is harmless.
	 */
	len = sizeof(nfibs);
	if (geteuid() == 0 &&
	    sysctlbyname("net.fibs", &nfibs, &len, NULL, 0) == 0 &&
	    (fib < 0 || fib >= nfibs))
		return (EINVAL);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	ifr.ifr_fib = fib;
	return (wgb_ioctl(SIOCSTUNFIB, &ifr));
}

int
wgb_get_tunfib(const char *ifname, int *fib)
{
	struct ifreq ifr;
	int err;

	if (fib == NULL)
		return (EINVAL);
	if ((err = wgb_check_name(ifname)) != 0)
		return (err);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	if ((err = wgb_ioctl(SIOCGTUNFIB, &ifr)) != 0)
		return (err);
	*fib = ifr.ifr_fib;
	return (0);
}
