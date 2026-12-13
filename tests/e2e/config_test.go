//go:build e2e && freebsd

package e2e

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func ptr[T any](v T) *T { return &v }

func prefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func pubOf(t *testing.T) wireguard.Key { return mustKey(t).PublicKey() }

func TestConfigureReadBack(t *testing.T) {
	d := newDevice(t)
	priv := mustKey(t)
	if err := d.Configure(wireguard.Config{PrivateKey: &priv, ListenPort: ptr(uint16(51910)), UserCookie: ptr(uint32(3))}); err != nil {
		t.Fatal(err)
	}
	info, err := d.Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != d.Name() || info.PublicKey != priv.PublicKey() || info.ListenPort != 51910 || info.UserCookie != 3 || len(info.Peers) != 0 {
		t.Fatalf("info = %+v", info)
	}
}

func TestListenPortZero(t *testing.T) {
	d := newDevice(t)
	priv := mustKey(t)
	if err := d.Configure(wireguard.Config{PrivateKey: &priv, ListenPort: ptr(uint16(0))}); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	info, err := d.Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.ListenPort == 0 {
		t.Fatal("kernel did not pick a listen port")
	}
}

func TestAddPeerUpsert(t *testing.T) {
	d := newDevice(t)
	pub := pubOf(t)
	ep := netip.MustParseAddrPort("192.0.2.7:51820")
	if err := d.AddPeer(wireguard.PeerConfig{PublicKey: pub, AllowedIPs: prefixes(t, "10.2.0.0/24"),
		PersistentKeepaliveInterval: ptr(25 * time.Second), Endpoint: &ep}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddPeer(wireguard.PeerConfig{PublicKey: pub, AllowedIPs: prefixes(t, "10.3.0.5/24")}); err != nil {
		t.Fatal(err)
	}
	peers, err := d.Peers()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 {
		t.Fatalf("peers = %+v", peers)
	}
	p := peers[0]
	if !slices.Equal(p.AllowedIPs, prefixes(t, "10.2.0.0/24", "10.3.0.0/24")) ||
		p.PersistentKeepaliveInterval != 25*time.Second || p.Endpoint != ep {
		t.Fatalf("peer = %+v", p)
	}
	if err := d.AddPeer(wireguard.PeerConfig{PublicKey: pub, Remove: true}); !errors.Is(err, wireguard.ErrInvalidConfig) {
		t.Fatalf("AddPeer(Remove) = %v", err)
	}
}

func TestAddPeerReplaceAndRemoveAIPs(t *testing.T) {
	d := newDevice(t)
	pub := pubOf(t)
	if err := d.AddPeer(wireguard.PeerConfig{PublicKey: pub, AllowedIPs: prefixes(t, "10.2.0.0/24", "fd00::/64")}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddPeer(wireguard.PeerConfig{PublicKey: pub, ReplaceAllowedIPs: true, AllowedIPs: prefixes(t, "10.9.0.0/16", "10.8.0.0/16")}); err != nil {
		t.Fatal(err)
	}
	peers, err := d.Peers()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || !slices.Equal(peers[0].AllowedIPs, prefixes(t, "10.8.0.0/16", "10.9.0.0/16")) {
		t.Fatalf("after replace: %+v", peers)
	}
	if err := d.AddPeer(wireguard.PeerConfig{PublicKey: pub, RemoveAllowedIPs: prefixes(t, "10.8.0.0/16")}); err != nil {
		t.Fatal(err)
	}
	peers, err = d.Peers()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || !slices.Equal(peers[0].AllowedIPs, prefixes(t, "10.9.0.0/16")) {
		t.Fatalf("after remove: %+v", peers)
	}
}

func TestRemovePeer(t *testing.T) {
	d := newDevice(t)
	p1, p2 := pubOf(t), pubOf(t)
	for _, k := range []wireguard.Key{p1, p2} {
		if err := d.AddPeer(wireguard.PeerConfig{PublicKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.RemovePeer(p1); err != nil {
		t.Fatal(err)
	}
	peers, err := d.Peers()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].PublicKey != p2 {
		t.Fatalf("peers = %+v", peers)
	}
	if err := d.RemovePeer(pubOf(t)); err != nil {
		t.Fatalf("RemovePeer(unknown) = %v", err)
	}
}

func TestReplacePeers(t *testing.T) {
	d := newDevice(t)
	for i := 0; i < 2; i++ {
		if err := d.AddPeer(wireguard.PeerConfig{PublicKey: pubOf(t)}); err != nil {
			t.Fatal(err)
		}
	}
	p3 := pubOf(t)
	if err := d.Configure(wireguard.Config{ReplacePeers: true, Peers: []wireguard.PeerConfig{{PublicKey: p3}}}); err != nil {
		t.Fatal(err)
	}
	peers, err := d.Peers()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].PublicKey != p3 {
		t.Fatalf("peers = %+v", peers)
	}
}

func TestSecrets(t *testing.T) {
	d := newDevice(t)
	priv, psk := mustKey(t), mustPSK(t)
	p1, p2 := pubOf(t), pubOf(t)
	if err := d.Configure(wireguard.Config{PrivateKey: &priv, Peers: []wireguard.PeerConfig{
		{PublicKey: p1, PresharedKey: &psk}, {PublicKey: p2}}}); err != nil {
		t.Fatal(err)
	}
	s, err := d.Secrets()
	if err != nil {
		t.Fatal(err)
	}
	if s.PrivateKey != priv || len(s.PresharedKeys) != 1 || s.PresharedKeys[p1] != psk {
		t.Fatalf("secrets = %+v", s)
	}
}

func TestClearPresharedKey(t *testing.T) {
	d := newDevice(t)
	priv, psk := mustKey(t), mustPSK(t)
	p1 := pubOf(t)
	if err := d.Configure(wireguard.Config{PrivateKey: &priv, Peers: []wireguard.PeerConfig{{PublicKey: p1, PresharedKey: &psk}}}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddPeer(wireguard.PeerConfig{PublicKey: p1, PresharedKey: &wireguard.PresharedKey{}}); err != nil {
		t.Fatal(err)
	}
	s, err := d.Secrets()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.PresharedKeys[p1]; ok {
		t.Fatalf("PSK not cleared: %+v", s)
	}
}

func TestStats(t *testing.T) {
	d := newDevice(t)
	want := []wireguard.Key{pubOf(t), pubOf(t), pubOf(t)}
	for _, k := range want {
		if err := d.AddPeer(wireguard.PeerConfig{PublicKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	st, err := d.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != len(want) {
		t.Fatalf("stats = %+v", st)
	}
	var got []wireguard.Key
	for _, s := range st {
		got = append(got, s.PublicKey)
		if s.RxBytes != 0 || s.TxBytes != 0 || !s.LastHandshake.IsZero() {
			t.Fatalf("stat = %+v", s)
		}
	}
	slices.SortFunc(got, func(a, b wireguard.Key) int { return slices.Compare(a[:], b[:]) })
	slices.SortFunc(want, func(a, b wireguard.Key) int { return slices.Compare(a[:], b[:]) })
	if !slices.Equal(got, want) {
		t.Fatalf("keys differ: %v vs %v", got, want)
	}
}

func TestConcurrentAddPeer(t *testing.T) {
	d := newDevice(t)
	const n = 32
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		k := pubOf(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- d.AddPeer(wireguard.PeerConfig{PublicKey: k})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	peers, err := d.Peers()
	if err != nil || len(peers) != n {
		t.Fatalf("peers = %d, %v", len(peers), err)
	}
}

func TestIPv4MappedEndpointReadBack(t *testing.T) {
	d := newDevice(t)
	ep := netip.MustParseAddrPort("[::ffff:192.0.2.9]:51820")
	if err := d.AddPeer(wireguard.PeerConfig{PublicKey: pubOf(t), Endpoint: &ep}); err != nil {
		t.Fatal(err)
	}
	peers, err := d.Peers()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].Endpoint != netip.MustParseAddrPort("192.0.2.9:51820") {
		t.Fatalf("peers = %+v", peers)
	}
}

// An IPv6 link-local endpoint keeps its zone through set and get.
func TestLinkLocalEndpointReadBack(t *testing.T) {
	d := newDevice(t)
	ep := netip.MustParseAddrPort("[fe80::1%lo0]:51820")
	if err := d.AddPeer(wireguard.PeerConfig{PublicKey: pubOf(t), Endpoint: &ep}); err != nil {
		t.Fatal(err)
	}
	peers, err := d.Peers()
	if err != nil || len(peers) != 1 || peers[0].Endpoint != ep {
		t.Fatalf("peers = %+v, %v", peers, err)
	}
}

func TestUnprivilegedRead(t *testing.T) {
	d := newDevice(t)
	priv, psk := mustKey(t), mustPSK(t)
	if err := d.Configure(wireguard.Config{PrivateKey: &priv, Peers: []wireguard.PeerConfig{{PublicKey: pubOf(t), PresharedKey: &psk}}}); err != nil {
		t.Fatal(err)
	}
	// A device with peers but no private key: unprivileged Secrets() must
	// still fail rather than return empty secrets.
	nokey := newDevice(t)
	if err := nokey.AddPeer(wireguard.PeerConfig{PublicKey: pubOf(t), PresharedKey: &psk}); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "wgunpriv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "e2e.test")
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-test.run=^TestUnprivilegedHelper$", "-test.v")
	cmd.Env = append(os.Environ(),
		"WG_HELPER_IFACE="+d.Name(),
		"WG_HELPER_PUBKEY="+priv.PublicKey().String(),
		"WG_HELPER_NOKEY_IFACE="+nokey.Name())
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}
	t.Logf("helper output:\n%s", out)
}

func TestUnprivilegedHelper(t *testing.T) {
	name := os.Getenv("WG_HELPER_IFACE")
	if name == "" {
		t.Skip("helper only")
	}
	d, err := wireguard.Open(name)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	info, err := d.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if got, want := info.PublicKey.String(), os.Getenv("WG_HELPER_PUBKEY"); got != want {
		t.Fatalf("Info public key = %s, want %s", got, want)
	}
	names, err := wireguard.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if !slices.Contains(names, name) {
		t.Fatalf("List = %v, missing %s", names, name)
	}
	if _, err := d.Secrets(); !errors.Is(err, wireguard.ErrPermission) {
		t.Fatalf("Secrets = %v", err)
	}
	nk, err := wireguard.Open(os.Getenv("WG_HELPER_NOKEY_IFACE"))
	if err != nil {
		t.Fatalf("Open no-key device: %v", err)
	}
	if s, err := nk.Secrets(); !errors.Is(err, wireguard.ErrPermission) {
		t.Fatalf("Secrets on device without private key = %+v, %v", s, err)
	}
	// Out of range, but the kernel's privilege check must come first.
	if err := d.SetTunnelFIB(4096); !errors.Is(err, wireguard.ErrPermission) {
		t.Fatalf("SetTunnelFIB(4096) = %v, want ErrPermission", err)
	}
	if err := d.Configure(wireguard.Config{UserCookie: ptr(uint32(9))}); !errors.Is(err, wireguard.ErrPermission) {
		t.Fatalf("Configure = %v", err)
	}
}
