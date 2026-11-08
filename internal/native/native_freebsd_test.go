//go:build freebsd

package native

import (
	"crypto/rand"
	"errors"
	"net/netip"
	"os"
	"sort"
	"syscall"
	"testing"

	"github.com/zombocoder/go-freebsd-ifc/clone"
	"github.com/zombocoder/go-freebsd-wireguard/internal/native/nvtest"
	"golang.org/x/crypto/curve25519"
)

func skipUnlessE2E(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if os.Getenv("WG_E2E") != "1" {
		t.Skip("set WG_E2E=1 to run kernel tests")
	}
}

// newIface creates a fresh wg interface destroyed at test end.
func newIface(t *testing.T) string {
	t.Helper()
	skipUnlessE2E(t)
	name, err := clone.Create("wg")
	if err != nil {
		t.Fatalf("clone.Create: %v", err)
	}
	t.Cleanup(func() {
		if err := clone.Destroy(name); err != nil {
			t.Errorf("clone.Destroy(%s): %v", name, err)
		}
	})
	return name
}

// randKey returns a clamped Curve25519 private key (also fine as a PSK or
// a stand-in peer public key). It takes no *testing.T so goroutines can use
// it; crypto/rand.Read does not fail (Go 1.24+), so a failure panics.
func randKey() [32]byte {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		panic(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k
}

func pubOf(t *testing.T, priv [32]byte) [32]byte {
	t.Helper()
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	var out [32]byte
	copy(out[:], p)
	return out
}

func ptr[T any](v T) *T { return &v }

func aips(ps ...string) []AllowedIP {
	var out []AllowedIP
	for _, p := range ps {
		out = append(out, AllowedIP{Prefix: netip.MustParsePrefix(p)})
	}
	return out
}

func mustSet(t *testing.T, name string, d *DeviceData) {
	t.Helper()
	if err := Set(name, d); err != nil {
		t.Fatalf("Set(%s): %v", name, err)
	}
}

func mustGet(t *testing.T, name string) *DeviceData {
	t.Helper()
	d, err := Get(name, true)
	if err != nil {
		t.Fatalf("Get(%s): %v", name, err)
	}
	return d
}

func prefixStrings(a []AllowedIP) []string {
	var out []string
	for _, x := range a {
		out = append(out, x.Prefix.String())
	}
	sort.Strings(out)
	return out
}

func assertPrefixes(t *testing.T, got []AllowedIP, want ...string) {
	t.Helper()
	sort.Strings(want)
	g := prefixStrings(got)
	if len(g) != len(want) {
		t.Fatalf("allowed ips = %v, want %v", g, want)
	}
	for i := range g {
		if g[i] != want[i] {
			t.Fatalf("allowed ips = %v, want %v", g, want)
		}
	}
}

func peerKeys(d *DeviceData) map[[32]byte]bool {
	m := map[[32]byte]bool{}
	for _, p := range d.Peers {
		m[p.PublicKey] = true
	}
	return m
}

func TestNativeRoundTrip(t *testing.T) {
	name := newIface(t)
	k, p, psk := randKey(), randKey(), randKey()
	ep := netip.MustParseAddrPort("192.0.2.1:51820")
	mustSet(t, name, &DeviceData{
		PrivateKey: &k,
		ListenPort: ptr[uint16](51900),
		UserCookie: ptr[uint32](7),
		Peers: []PeerData{{
			PublicKey:    p,
			PresharedKey: &psk,
			Endpoint:     &ep,
			Keepalive:    ptr[uint16](25),
			AllowedIPs:   aips("10.1.0.0/24", "fd00::/64"),
		}},
	})
	d := mustGet(t, name)
	if d.PrivateKey == nil || *d.PrivateKey != k {
		t.Errorf("PrivateKey mismatch")
	}
	if d.PublicKey == nil || *d.PublicKey != pubOf(t, k) {
		t.Errorf("PublicKey mismatch")
	}
	if d.ListenPort == nil || *d.ListenPort != 51900 {
		t.Errorf("ListenPort = %v", d.ListenPort)
	}
	if d.UserCookie == nil || *d.UserCookie != 7 {
		t.Errorf("UserCookie = %v", d.UserCookie)
	}
	if len(d.Peers) != 1 {
		t.Fatalf("peers = %d, want 1", len(d.Peers))
	}
	gp := d.Peers[0]
	if gp.PublicKey != p {
		t.Errorf("peer PublicKey mismatch")
	}
	if gp.PresharedKey == nil || *gp.PresharedKey != psk {
		t.Errorf("PresharedKey mismatch")
	}
	if gp.Endpoint == nil || *gp.Endpoint != ep {
		t.Errorf("Endpoint = %v, want %v", gp.Endpoint, ep)
	}
	if gp.Keepalive == nil || *gp.Keepalive != 25 {
		t.Errorf("Keepalive = %v", gp.Keepalive)
	}
	assertPrefixes(t, gp.AllowedIPs, "10.1.0.0/24", "fd00::/64")
	if !gp.LastHandshake.IsZero() {
		t.Errorf("LastHandshake = %v, want zero", gp.LastHandshake)
	}
	if gp.RxBytes != 0 || gp.TxBytes != 0 {
		t.Errorf("rx/tx = %d/%d", gp.RxBytes, gp.TxBytes)
	}
}

func TestNativeIPv6Endpoint(t *testing.T) {
	name := newIface(t)
	p := randKey()
	ep := netip.MustParseAddrPort("[2001:db8::1]:51820")
	mustSet(t, name, &DeviceData{Peers: []PeerData{{PublicKey: p, Endpoint: &ep}}})
	d := mustGet(t, name)
	if len(d.Peers) != 1 || d.Peers[0].Endpoint == nil || *d.Peers[0].Endpoint != ep {
		t.Fatalf("peers = %+v, want endpoint %v", d.Peers, ep)
	}
}

func TestNativeRemoveAllowedIP(t *testing.T) {
	name := newIface(t)
	p := randKey()
	mustSet(t, name, &DeviceData{Peers: []PeerData{{PublicKey: p, AllowedIPs: aips("10.2.0.0/24", "10.3.0.0/24")}}})
	mustSet(t, name, &DeviceData{Peers: []PeerData{{PublicKey: p, AllowedIPs: []AllowedIP{
		{Prefix: netip.MustParsePrefix("10.3.0.0/24"), Remove: true},
	}}}})
	d := mustGet(t, name)
	if len(d.Peers) != 1 {
		t.Fatalf("peers = %d", len(d.Peers))
	}
	assertPrefixes(t, d.Peers[0].AllowedIPs, "10.2.0.0/24")
}

func TestNativeReplaceAllowedIPs(t *testing.T) {
	name := newIface(t)
	p := randKey()
	mustSet(t, name, &DeviceData{Peers: []PeerData{{PublicKey: p, AllowedIPs: aips("10.2.0.0/24", "10.3.0.0/24")}}})
	mustSet(t, name, &DeviceData{Peers: []PeerData{{PublicKey: p, ReplaceAllowedIPs: true, AllowedIPs: aips("10.4.0.0/16")}}})
	d := mustGet(t, name)
	if len(d.Peers) != 1 {
		t.Fatalf("peers = %d", len(d.Peers))
	}
	assertPrefixes(t, d.Peers[0].AllowedIPs, "10.4.0.0/16")
}

func TestNativeRemovePeer(t *testing.T) {
	name := newIface(t)
	p1, p2 := randKey(), randKey()
	mustSet(t, name, &DeviceData{Peers: []PeerData{{PublicKey: p1}, {PublicKey: p2}}})
	mustSet(t, name, &DeviceData{Peers: []PeerData{{PublicKey: p1, Remove: true}}})
	keys := peerKeys(mustGet(t, name))
	if len(keys) != 1 || !keys[p2] {
		t.Fatalf("expected only p2, got %d peers", len(keys))
	}
}

func TestNativeReplacePeers(t *testing.T) {
	name := newIface(t)
	p1, p2, p3 := randKey(), randKey(), randKey()
	mustSet(t, name, &DeviceData{Peers: []PeerData{{PublicKey: p1}, {PublicKey: p2}}})
	mustSet(t, name, &DeviceData{ReplacePeers: true, Peers: []PeerData{{PublicKey: p3}}})
	keys := peerKeys(mustGet(t, name))
	if len(keys) != 1 || !keys[p3] {
		t.Fatalf("expected only p3, got %d peers", len(keys))
	}
}

func TestNativeManyPeers(t *testing.T) {
	name := newIface(t)
	const n = 256
	var peers []PeerData
	for i := 0; i < n; i++ {
		v4 := netip.AddrFrom4([4]byte{10, byte(i), 0, 0})
		v6 := netip.AddrFrom16([16]byte{0xfd, 0, 0, byte(i)})
		peers = append(peers, PeerData{
			PublicKey: randKey(),
			AllowedIPs: []AllowedIP{
				{Prefix: netip.PrefixFrom(v4, 16)},
				{Prefix: netip.PrefixFrom(v6, 32)},
			},
		})
	}
	mustSet(t, name, &DeviceData{Peers: peers})
	d := mustGet(t, name)
	if len(d.Peers) != n {
		t.Fatalf("peers = %d, want %d", len(d.Peers), n)
	}
	total := 0
	keys := peerKeys(d)
	for _, p := range peers {
		if !keys[p.PublicKey] {
			t.Fatalf("peer missing from Get")
		}
	}
	for _, p := range d.Peers {
		total += len(p.AllowedIPs)
	}
	if total != 2*n {
		t.Fatalf("allowed ips = %d, want %d", total, 2*n)
	}
}

// lo0 exists but is not wg(4): the loopback driver rejects the unknown
// ioctl. Observed errno on FreeBSD 15.1: EINVAL.
func TestNativeNotWireGuard(t *testing.T) {
	skipUnlessE2E(t)
	_, err := Get("lo0", false)
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("Get(lo0) err = %v (%#v), want EINVAL", err, err)
	}
	if err := Set("lo0", &DeviceData{}); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("Set(lo0) err = %v, want EINVAL", err)
	}
}

// Observed errno on FreeBSD 15.1 for a nonexistent interface: ENXIO.
func TestNativeMissingIface(t *testing.T) {
	skipUnlessE2E(t)
	if _, err := Get("wg9999", false); !errors.Is(err, syscall.ENXIO) {
		t.Fatalf("Get(wg9999) err = %v, want ENXIO", err)
	}
	if err := Set("wg9999", &DeviceData{}); !errors.Is(err, syscall.ENXIO) {
		t.Fatalf("Set(wg9999) err = %v, want ENXIO", err)
	}
}

func TestNativeProbe(t *testing.T) {
	name := newIface(t)
	if err := Probe(name); err != nil {
		t.Fatalf("Probe(%s) = %v", name, err)
	}
	if err := Probe("lo0"); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("Probe(lo0) = %v, want EINVAL", err)
	}
	if err := Probe("wg9999"); !errors.Is(err, syscall.ENXIO) {
		t.Fatalf("Probe(wg9999) = %v, want ENXIO", err)
	}
}

func TestNativeNameTooLong(t *testing.T) {
	long := "wg0123456789abcdef"
	if _, err := Get(long, false); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Fatalf("Get err = %v, want ENAMETOOLONG", err)
	}
	if err := Set(long, &DeviceData{}); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Fatalf("Set err = %v, want ENAMETOOLONG", err)
	}
	if err := SetTunnelFIB(long, 0); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Fatalf("SetTunnelFIB err = %v, want ENAMETOOLONG", err)
	}
	if _, err := TunnelFIB(long); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Fatalf("TunnelFIB err = %v, want ENAMETOOLONG", err)
	}
}

func TestNativeTunnelFIB(t *testing.T) {
	name := newIface(t)
	if err := SetTunnelFIB(name, 0); err != nil {
		t.Fatalf("SetTunnelFIB(0): %v", err)
	}
	fib, err := TunnelFIB(name)
	if err != nil || fib != 0 {
		t.Fatalf("TunnelFIB = %d, %v; want 0, nil", fib, err)
	}
	// The interface is down (no UDP sockets), so the kernel itself would
	// accept any value; the bridge bounds it by net.fibs.
	for _, bad := range []int{4096, -1} {
		if err := SetTunnelFIB(name, bad); !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("SetTunnelFIB(%d) err = %v, want EINVAL", bad, err)
		}
	}
	if fib, err := TunnelFIB(name); err != nil || fib != 0 {
		t.Fatalf("TunnelFIB after rejected set = %d, %v; want 0, nil", fib, err)
	}
	if _, err := TunnelFIB("wg9999"); !errors.Is(err, syscall.ENXIO) {
		t.Fatalf("TunnelFIB(wg9999) err = %v, want ENXIO", err)
	}
}

// Get must not fail or truncate while another writer grows the config.
// Whether a write lands between the size probe and the fetch is up to the
// scheduler, so this may (but need not) exercise the ENOSPC retry.
func TestNativeGetWhileGrowing(t *testing.T) {
	name := newIface(t)
	const n = 200
	done := make(chan error, 1)
	go func() {
		for i := 0; i < n; i++ {
			p := PeerData{PublicKey: randKey(), AllowedIPs: []AllowedIP{
				{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 9, byte(i), 0}), 24)},
			}}
			if err := Set(name, &DeviceData{Peers: []PeerData{p}}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	last := -1
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Set: %v", err)
			}
			if d := mustGet(t, name); len(d.Peers) != n {
				t.Fatalf("peers = %d, want %d", len(d.Peers), n)
			}
			return
		default:
		}
		d := mustGet(t, name)
		if len(d.Peers) < last {
			t.Fatalf("peer count went backwards: %d < %d", len(d.Peers), last)
		}
		last = len(d.Peers)
	}
}

// Get without secrets must not return the private key or any preshared key,
// even to root; with secrets it returns both.
func TestNativeGetWithoutSecrets(t *testing.T) {
	name := newIface(t)
	k, p1, p2, psk := randKey(), randKey(), randKey(), randKey()
	mustSet(t, name, &DeviceData{
		PrivateKey: &k,
		Peers:      []PeerData{{PublicKey: p1, PresharedKey: &psk}, {PublicKey: p2}},
	})

	d, err := Get(name, false)
	if err != nil {
		t.Fatalf("Get(%s, false): %v", name, err)
	}
	if d.PrivateKey != nil {
		t.Errorf("Get(false): PrivateKey present")
	}
	if d.PublicKey == nil || *d.PublicKey != pubOf(t, k) {
		t.Errorf("Get(false): PublicKey missing or wrong")
	}
	if len(d.Peers) != 2 {
		t.Fatalf("Get(false): peers = %d, want 2", len(d.Peers))
	}
	for i, p := range d.Peers {
		if p.PresharedKey != nil {
			t.Errorf("Get(false): peer %d PresharedKey present", i)
		}
	}

	d = mustGet(t, name)
	if d.PrivateKey == nil || *d.PrivateKey != k {
		t.Errorf("Get(true): PrivateKey missing or wrong")
	}
	for _, p := range d.Peers {
		if p.PresharedKey == nil {
			t.Errorf("Get(true): peer without preshared-key field")
			continue
		}
		want := [32]byte{}
		if p.PublicKey == p1 {
			want = psk
		}
		if *p.PresharedKey != want {
			t.Errorf("Get(true): wrong PresharedKey")
		}
	}
}

func sockaddrIn(port uint16, a [4]byte) []byte {
	b := make([]byte, 16) // struct sockaddr_in
	b[0], b[1] = 16, byte(syscall.AF_INET)
	b[2], b[3] = byte(port>>8), byte(port)
	copy(b[4:8], a[:])
	return b
}

func packedDevice(peer *nvtest.List) []byte {
	return packedDeviceKey(randKey(), peer)
}

func packedDeviceKey(priv [32]byte, peer *nvtest.List) []byte {
	return nvtest.New().
		Binary("private-key", priv[:]).
		Number("listen-port", 51820).
		Lists("peers", peer).
		Pack()
}

func TestNativeDecodeSecrets(t *testing.T) {
	priv, pub, psk := randKey(), randKey(), randKey()
	packed := packedDeviceKey(priv, nvtest.New().Binary("public-key", pub[:]).Binary("preshared-key", psk[:]))
	d, err := decode(packed, false)
	if err != nil {
		t.Fatalf("decode(false): %v", err)
	}
	if d.PrivateKey != nil || len(d.Peers) != 1 || d.Peers[0].PresharedKey != nil {
		t.Fatalf("decode(false) returned secrets: %+v", d)
	}
	if d.ListenPort == nil || *d.ListenPort != 51820 || d.Peers[0].PublicKey != pub {
		t.Fatalf("decode(false) = %+v", d)
	}
	d, err = decode(packed, true)
	if err != nil {
		t.Fatalf("decode(true): %v", err)
	}
	if d.PrivateKey == nil || *d.PrivateKey != priv || len(d.Peers) != 1 || d.Peers[0].PresharedKey == nil || *d.Peers[0].PresharedKey != psk {
		t.Fatalf("decode(true) = %+v", d)
	}
	// A malformed key is rejected whether or not secrets are copied.
	bad := packedDevice(nvtest.New().Binary("public-key", pub[:]).Binary("preshared-key", psk[:31]))
	for _, ws := range []bool{false, true} {
		if _, err := decode(bad, ws); !errors.Is(err, syscall.EBADMSG) {
			t.Errorf("decode(short psk, %v) err = %v, want EBADMSG", ws, err)
		}
	}
}

func TestNativeDecodeEndpointFamily(t *testing.T) {
	pub := randKey()
	ep := sockaddrIn(51820, [4]byte{192, 0, 2, 1})
	d, err := decode(packedDevice(nvtest.New().Binary("public-key", pub[:]).Binary("endpoint", ep)), false)
	if err != nil {
		t.Fatalf("decode(AF_INET endpoint): %v", err)
	}
	if want := netip.MustParseAddrPort("192.0.2.1:51820"); len(d.Peers) != 1 || d.Peers[0].Endpoint == nil || *d.Peers[0].Endpoint != want {
		t.Fatalf("decode(AF_INET endpoint) = %+v, want endpoint %v", d.Peers, want)
	}

	// Same size as a sockaddr_in, but AF_LOCAL: a malformed reply, not an
	// unset endpoint.
	ep[1] = byte(syscall.AF_LOCAL)
	if _, err := decode(packedDevice(nvtest.New().Binary("public-key", pub[:]).Binary("endpoint", ep)), false); !errors.Is(err, syscall.EBADMSG) {
		t.Fatalf("decode(AF_LOCAL endpoint) err = %v, want EBADMSG", err)
	}
}

// For an unprivileged caller the kernel's answer (EPERM for an existing
// interface, ENXIO for a missing one) must win over the bridge's own FIB
// range check.
func TestNativeTunnelFIBUnprivileged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires a non-root user")
	}
	if err := SetTunnelFIB("wg9999", 4096); !errors.Is(err, syscall.ENXIO) {
		t.Fatalf("SetTunnelFIB(wg9999, 4096) as non-root err = %v, want ENXIO", err)
	}
}
