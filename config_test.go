package wireguard

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zombocoder/go-freebsd-wireguard/internal/native"
)

func testKey(b byte) Key {
	var k Key
	for i := range k {
		k[i] = b
	}
	return k
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestNormalizePrefix(t *testing.T) {
	p, err := PeerConfig{
		PublicKey:  testKey(1),
		AllowedIPs: []netip.Prefix{pfx("10.0.0.5/24"), pfx("2001:db8::1/64")},
	}.toNative()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.AllowedIPs) != 2 {
		t.Fatalf("got %d allowed ips", len(p.AllowedIPs))
	}
	if got := p.AllowedIPs[0].Prefix; got != pfx("10.0.0.0/24") {
		t.Errorf("v4: got %v", got)
	}
	if got := p.AllowedIPs[1].Prefix; got != pfx("2001:db8::/64") {
		t.Errorf("v6: got %v", got)
	}
}

func TestNormalizeEndpoint(t *testing.T) {
	ep := netip.MustParseAddrPort("[::ffff:1.2.3.4]:51820")
	p, err := PeerConfig{PublicKey: testKey(1), Endpoint: &ep}.toNative()
	if err != nil {
		t.Fatal(err)
	}
	if p.Endpoint == nil || !p.Endpoint.Addr().Is4() || p.Endpoint.String() != "1.2.3.4:51820" {
		t.Errorf("got %v", p.Endpoint)
	}

	z := netip.MustParseAddrPort("[fe80::1%em0]:51820")
	p, err = PeerConfig{PublicKey: testKey(1), Endpoint: &z}.toNative()
	if err != nil {
		t.Fatal(err)
	}
	if p.Endpoint == nil || p.Endpoint.String() != "[fe80::1%em0]:51820" {
		t.Errorf("link-local zone not kept: %v", p.Endpoint)
	}
}

func TestKeepalive(t *testing.T) {
	dur := func(d time.Duration) *time.Duration { return &d }
	for _, tc := range []struct {
		name string
		in   *time.Duration
		want *uint16
		bad  bool
	}{
		{"25s", dur(25 * time.Second), ptr(uint16(25)), false},
		{"zero", dur(0), ptr(uint16(0)), false},
		{"max", dur(65535 * time.Second), ptr(uint16(65535)), false},
		{"nil", nil, nil, false},
		{"fraction", dur(1500 * time.Millisecond), nil, true},
		{"too big", dur(65536 * time.Second), nil, true},
		{"negative", dur(-time.Second), nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := PeerConfig{PublicKey: testKey(1), PersistentKeepaliveInterval: tc.in}.toNative()
			if tc.bad {
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (p.Keepalive == nil) != (tc.want == nil) || (tc.want != nil && *p.Keepalive != *tc.want) {
				t.Errorf("got %v want %v", p.Keepalive, tc.want)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func TestRejects(t *testing.T) {
	zeroPort := netip.MustParseAddrPort("1.2.3.4:0")
	var invalidEP netip.AddrPort
	for name, p := range map[string]PeerConfig{
		"zero key":      {},
		"port 0":        {PublicKey: testKey(1), Endpoint: &zeroPort},
		"invalid ep":    {PublicKey: testKey(1), Endpoint: &invalidEP},
		"invalid addr":  {PublicKey: testKey(1), AllowedIPs: []netip.Prefix{{}}},
		"invalid rm":    {PublicKey: testKey(1), RemoveAllowedIPs: []netip.Prefix{{}}},
		"add and rm":    {PublicKey: testKey(1), AllowedIPs: []netip.Prefix{pfx("10.0.0.0/24")}, RemoveAllowedIPs: []netip.Prefix{pfx("10.0.0.7/24")}},
		"remove+ips":    {PublicKey: testKey(1), Remove: true, AllowedIPs: []netip.Prefix{pfx("10.0.0.0/24")}},
		"remove+psk":    {PublicKey: testKey(1), Remove: true, PresharedKey: ptr(PresharedKey(testKey(2)))},
		"remove+replac": {PublicKey: testKey(1), Remove: true, ReplaceAllowedIPs: true},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := p.toNative(); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("err = %v", err)
			}
		})
	}

	if _, err := (Config{Peers: []PeerConfig{{}}}).toNative(); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("config with bad peer: %v", err)
	}
	if _, err := (PeerConfig{PublicKey: testKey(1), Remove: true}).toNative(); err != nil {
		t.Errorf("plain remove: %v", err)
	}
}

func TestRemoveAllowedIPsFlag(t *testing.T) {
	a, b := pfx("10.0.0.0/24"), pfx("10.1.0.0/16")
	p, err := PeerConfig{PublicKey: testKey(1), AllowedIPs: []netip.Prefix{a}, RemoveAllowedIPs: []netip.Prefix{b}}.toNative()
	if err != nil {
		t.Fatal(err)
	}
	want := []native.AllowedIP{{Prefix: a}, {Prefix: b, Remove: true}}
	if len(p.AllowedIPs) != 2 || p.AllowedIPs[0] != want[0] || p.AllowedIPs[1] != want[1] {
		t.Errorf("got %v", p.AllowedIPs)
	}
}

func TestConfigToNative(t *testing.T) {
	priv := PrivateKey(testKey(7))
	c := Config{PrivateKey: &priv, ListenPort: ptr(uint16(51820)), UserCookie: ptr(uint32(9)), ReplacePeers: true,
		Peers: []PeerConfig{{PublicKey: testKey(1), PresharedKey: ptr(PresharedKey(testKey(2)))}}}
	d, err := c.toNative()
	if err != nil {
		t.Fatal(err)
	}
	if d.PrivateKey == nil || *d.PrivateKey != [32]byte(priv) || *d.ListenPort != 51820 || *d.UserCookie != 9 || !d.ReplacePeers {
		t.Errorf("bad device: %+v", d)
	}
	if d.PublicKey != nil {
		t.Error("PublicKey must be get-only")
	}
	if len(d.Peers) != 1 || d.Peers[0].PresharedKey == nil || *d.Peers[0].PresharedKey != [32]byte(testKey(2)) {
		t.Errorf("bad peers: %+v", d.Peers)
	}
}

func sampleNative() *native.DeviceData {
	priv, pub, psk := [32]byte(testKey(7)), [32]byte(testKey(8)), [32]byte(testKey(2))
	ep := netip.MustParseAddrPort("1.2.3.4:51820")
	hs := time.Unix(1700000000, 0)
	return &native.DeviceData{
		PrivateKey: &priv, PublicKey: &pub, ListenPort: ptr(uint16(51820)), UserCookie: ptr(uint32(5)),
		Peers: []native.PeerData{
			{PublicKey: [32]byte(testKey(1)), PresharedKey: &psk, Endpoint: &ep, Keepalive: ptr(uint16(25)),
				AllowedIPs: []native.AllowedIP{{Prefix: pfx("10.0.0.0/24")}}, LastHandshake: hs, RxBytes: 10, TxBytes: 20},
			{PublicKey: [32]byte(testKey(3)), PresharedKey: &[32]byte{}},
		},
	}
}

func TestInfoDropsSecrets(t *testing.T) {
	info := infoFromNative("wg0", sampleNative())
	if info.Name != "wg0" || info.PublicKey != testKey(8) || info.ListenPort != 51820 || info.UserCookie != 5 || len(info.Peers) != 2 {
		t.Fatalf("bad info: %+v", info)
	}
	p := info.Peers[0]
	if p.PublicKey != testKey(1) || p.Endpoint.String() != "1.2.3.4:51820" || p.PersistentKeepaliveInterval != 25*time.Second ||
		len(p.AllowedIPs) != 1 || !p.LastHandshake.Equal(time.Unix(1700000000, 0)) || p.RxBytes != 10 || p.TxBytes != 20 {
		t.Errorf("bad peer: %+v", p)
	}
	if q := info.Peers[1]; q.Endpoint.IsValid() || q.PersistentKeepaliveInterval != 0 || !q.LastHandshake.IsZero() {
		t.Errorf("bad empty peer: %+v", q)
	}

	d := sampleNative()
	d.PublicKey = nil
	if got := infoFromNative("wg0", d).PublicKey; !got.IsZero() {
		t.Errorf("nil public key should give zero, got %v", got)
	}

	s, err := secretsFromNative(sampleNative())
	if err != nil {
		t.Fatal(err)
	}
	if s.PrivateKey != PrivateKey(testKey(7)) {
		t.Error("private key not returned")
	}
	if len(s.PresharedKeys) != 1 || s.PresharedKeys[testKey(1)] != PresharedKey(testKey(2)) {
		t.Errorf("psks: %v", s.PresharedKeys)
	}
	if _, ok := s.PresharedKeys[testKey(3)]; ok {
		t.Error("zero psk must be omitted")
	}
}

func TestSecretsPermission(t *testing.T) {
	d := sampleNative()
	d.PrivateKey = nil
	if _, err := secretsFromNative(d); !errors.Is(err, ErrPermission) {
		t.Errorf("err = %v", err)
	}
	d.PublicKey = nil
	if _, err := secretsFromNative(d); err != nil {
		t.Errorf("no device keys, every peer has the PSK field: %v", err)
	}

	// No private key, and a peer without the preshared-key field: the kernel
	// sends that field to privileged callers always, so this is unprivileged.
	d.Peers[1].PresharedKey = nil
	if _, err := secretsFromNative(d); !errors.Is(err, ErrPermission) {
		t.Errorf("peer without PSK field, no keys: err = %v", err)
	}

	if s, err := secretsFromNative(&native.DeviceData{}); err != nil || !s.PrivateKey.IsZero() || len(s.PresharedKeys) != 0 {
		t.Errorf("empty device: %+v, %v", s, err)
	}
}

func TestDuplicatePeerPublicKey(t *testing.T) {
	c := Config{Peers: []PeerConfig{{PublicKey: testKey(1)}, {PublicKey: testKey(2)}, {PublicKey: testKey(1), Remove: true}}}
	_, err := c.toNative()
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
	if msg := err.Error(); !strings.Contains(msg, "Peers[2]") || !strings.Contains(msg, "Peers[0]") {
		t.Errorf("error %q does not name both indexes", msg)
	}
	if _, err := (Config{Peers: []PeerConfig{{PublicKey: testKey(1)}, {PublicKey: testKey(2)}}}).toNative(); err != nil {
		t.Errorf("distinct keys: %v", err)
	}
}

func TestDedupPrefixes(t *testing.T) {
	p, err := PeerConfig{
		PublicKey:        testKey(1),
		AllowedIPs:       []netip.Prefix{pfx("10.0.0.0/24"), pfx("10.0.0.9/24"), pfx("fd00::/64"), pfx("10.0.0.0/24"), pfx("fd00::1/64")},
		RemoveAllowedIPs: []netip.Prefix{pfx("10.1.0.0/16"), pfx("10.1.2.3/16")},
	}.toNative()
	if err != nil {
		t.Fatal(err)
	}
	want := []native.AllowedIP{
		{Prefix: pfx("10.0.0.0/24")},
		{Prefix: pfx("fd00::/64")},
		{Prefix: pfx("10.1.0.0/16"), Remove: true},
	}
	if !slices.Equal(p.AllowedIPs, want) {
		t.Errorf("got %v, want %v", p.AllowedIPs, want)
	}
}
