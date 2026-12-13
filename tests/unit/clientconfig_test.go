package unit

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func mustParseKey(t *testing.T, s string) wireguard.Key {
	t.Helper()
	k, err := wireguard.ParseKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func validClientConfig(t *testing.T) wireguard.ClientConfig {
	t.Helper()
	psk, err := wireguard.ParsePresharedKey("Om/2B+2J2GHE/cshYzPDqseYhd0O9GVuDTecaNm+nEY=")
	if err != nil {
		t.Fatal(err)
	}
	priv, err := wireguard.ParsePrivateKey("uHVcCTTEBPbVAgdQ7mxJZiG6lBUm42T+zg5hCu5H+VA=")
	if err != nil {
		t.Fatal(err)
	}
	ka := time.Duration(0)
	return wireguard.ClientConfig{
		Interface: wireguard.ClientInterface{
			PrivateKey: priv,
			Addresses:  []netip.Prefix{netip.MustParsePrefix("10.8.0.3/24")},
			DNS:        []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		},
		Peers: []wireguard.ClientPeer{{
			PublicKey:           mustParseKey(t, "IcHMnBxcqACTzdWKMkZz1Dn9gssjIQ/zjVVcWK0pp0Q="),
			PresharedKey:        &psk,
			AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			PersistentKeepalive: &ka,
			Endpoint:            "192.168.88.50:51820",
		}},
	}
}

func TestClientConfigGolden(t *testing.T) {
	want := `[Interface]
PrivateKey = uHVcCTTEBPbVAgdQ7mxJZiG6lBUm42T+zg5hCu5H+VA=
Address = 10.8.0.3/24
DNS = 1.1.1.1

[Peer]
PublicKey = IcHMnBxcqACTzdWKMkZz1Dn9gssjIQ/zjVVcWK0pp0Q=
PresharedKey = Om/2B+2J2GHE/cshYzPDqseYhd0O9GVuDTecaNm+nEY=
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 0
Endpoint = 192.168.88.50:51820
`
	got, err := validClientConfig(t).MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestClientConfigOptionalFields(t *testing.T) {
	c := validClientConfig(t)
	c.Interface.Addresses = append(c.Interface.Addresses, netip.MustParsePrefix("fd00::3/64"))
	c.Interface.DNS = append(c.Interface.DNS, netip.MustParseAddr("2606:4700:4700::1111"))
	c.Interface.DNSSearch = []string{"corp.example"}
	c.Interface.MTU = 1420
	c.Interface.ListenPort = 51821
	c.Peers[0].PresharedKey = nil
	c.Peers[0].PersistentKeepalive = nil
	c.Peers[0].Endpoint = "vpn.example.com:51820"
	c.Peers = append(c.Peers, wireguard.ClientPeer{
		PublicKey:  mustParseKey(t, "Om/2B+2J2GHE/cshYzPDqseYhd0O9GVuDTecaNm+nEY="),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")},
	})
	got, err := c.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	for _, line := range []string{
		"Address = 10.8.0.3/24, fd00::3/64\n",
		"DNS = 1.1.1.1, 2606:4700:4700::1111, corp.example\n",
		"MTU = 1420\n",
		"ListenPort = 51821\n",
		"Endpoint = vpn.example.com:51820\n",
		"\n\n[Peer]\nPublicKey = Om/2B+2J2GHE/cshYzPDqseYhd0O9GVuDTecaNm+nEY=\nAllowedIPs = 10.9.0.0/24\n",
	} {
		if !strings.Contains(s, line) {
			t.Errorf("missing %q in:\n%s", line, s)
		}
	}
	for _, absent := range []string{"PresharedKey", "PersistentKeepalive"} {
		if strings.Contains(s, absent) {
			t.Errorf("unexpected %s in:\n%s", absent, s)
		}
	}
	if strings.Count(s, "[Peer]") != 2 {
		t.Errorf("want 2 [Peer] sections:\n%s", s)
	}
}

func TestClientConfigNormalizesAddresses(t *testing.T) {
	c := validClientConfig(t)
	c.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.8.0.7/24")}
	got, err := c.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	// Interface addresses keep the host part; AllowedIPs are networks.
	if !strings.Contains(string(got), "AllowedIPs = 10.8.0.0/24\n") || !strings.Contains(string(got), "Address = 10.8.0.3/24\n") {
		t.Fatalf("unexpected normalization:\n%s", got)
	}
}

func TestClientConfigInvalid(t *testing.T) {
	ka := 1500 * time.Millisecond
	big := 65536 * time.Second
	for name, mutate := range map[string]func(*wireguard.ClientConfig){
		"zero private key":   func(c *wireguard.ClientConfig) { c.Interface.PrivateKey = wireguard.PrivateKey{} },
		"no peers":           func(c *wireguard.ClientConfig) { c.Peers = nil },
		"zero peer key":      func(c *wireguard.ClientConfig) { c.Peers[0].PublicKey = wireguard.Key{} },
		"endpoint no port":   func(c *wireguard.ClientConfig) { c.Peers[0].Endpoint = "192.168.88.50" },
		"endpoint bad port":  func(c *wireguard.ClientConfig) { c.Peers[0].Endpoint = "host:0" },
		"endpoint newline":   func(c *wireguard.ClientConfig) { c.Peers[0].Endpoint = "host:1\nPostUp = x" },
		"fractional ka":      func(c *wireguard.ClientConfig) { c.Peers[0].PersistentKeepalive = &ka },
		"ka too big":         func(c *wireguard.ClientConfig) { c.Peers[0].PersistentKeepalive = &big },
		"invalid address":    func(c *wireguard.ClientConfig) { c.Interface.Addresses = []netip.Prefix{{}} },
		"invalid allowed ip": func(c *wireguard.ClientConfig) { c.Peers[0].AllowedIPs = []netip.Prefix{{}} },
		"invalid dns":        func(c *wireguard.ClientConfig) { c.Interface.DNS = []netip.Addr{{}} },
		"dns search newline": func(c *wireguard.ClientConfig) { c.Interface.DNSSearch = []string{"a\nb"} },
		"negative mtu":       func(c *wireguard.ClientConfig) { c.Interface.MTU = -1 },
		"mtu too small":      func(c *wireguard.ClientConfig) { c.Interface.MTU = 100 },
		"mtu too big":        func(c *wireguard.ClientConfig) { c.Interface.MTU = 70000 },
		"dns zone injection": func(c *wireguard.ClientConfig) {
			c.Interface.DNS = []netip.Addr{netip.MustParseAddr("fe80::1").WithZone("x\nPostUp = id")}
		},
		"dns zone":       func(c *wireguard.ClientConfig) { c.Interface.DNS = []netip.Addr{netip.MustParseAddr("fe80::1%em0")} },
		"duplicate peer": func(c *wireguard.ClientConfig) { c.Peers = append(c.Peers, c.Peers[0]) },
		"peer is self":   func(c *wireguard.ClientConfig) { c.Peers[0].PublicKey = c.Interface.PrivateKey.PublicKey() },
		"port with sign": func(c *wireguard.ClientConfig) { c.Peers[0].Endpoint = "host:+80" },
		"port leading 0": func(c *wireguard.ClientConfig) { c.Peers[0].Endpoint = "host:0080" },
		"endpoint hash":  func(c *wireguard.ClientConfig) { c.Peers[0].Endpoint = "ho#st:51820" },
		"endpoint comma": func(c *wireguard.ClientConfig) { c.Peers[0].Endpoint = "a,b:51820" },
		"bare ipv6":      func(c *wireguard.ClientConfig) { c.Peers[0].Endpoint = "2001:db8::1:51820" },
		"empty host":     func(c *wireguard.ClientConfig) { c.Peers[0].Endpoint = ":51820" },
	} {
		c := validClientConfig(t)
		mutate(&c)
		if _, err := c.MarshalText(); !errors.Is(err, wireguard.ErrInvalidConfig) {
			t.Errorf("%s: err = %v, want ErrInvalidConfig", name, err)
		}
	}
}

func TestClientConfigEndpointForms(t *testing.T) {
	for _, ep := range []string{
		"192.168.88.50:51820",
		"vpn.example.com:51820",
		"[2001:db8::1]:51820",
		"[fe80::1%en0]:51820",
		"host:1",
		"host:65535",
	} {
		c := validClientConfig(t)
		c.Peers[0].Endpoint = ep
		got, err := c.MarshalText()
		if err != nil {
			t.Errorf("Endpoint %q: %v", ep, err)
			continue
		}
		if !strings.Contains(string(got), "Endpoint = "+ep+"\n") {
			t.Errorf("Endpoint %q not rendered:\n%s", ep, got)
		}
	}
}

func TestClientConfigMTUBounds(t *testing.T) {
	for _, mtu := range []int{576, 1420, 65535} {
		c := validClientConfig(t)
		c.Interface.MTU = mtu
		if _, err := c.MarshalText(); err != nil {
			t.Errorf("MTU %d: %v", mtu, err)
		}
	}
}
