package wireguard

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ClientConfig is a wg-quick style configuration file for a WireGuard client,
// as imported by the WireGuard apps on macOS, iOS, Windows, Android and by
// wg-quick(8). It is plain data: building and rendering one does not touch
// the kernel.
//
// MarshalText renders it:
//
//	[Interface]
//	PrivateKey = ...
//	Address = 10.8.0.2/32
//	DNS = 1.1.1.1
//
//	[Peer]
//	PublicKey = ...
//	PresharedKey = ...
//	AllowedIPs = 10.8.0.0/24
//	PersistentKeepalive = 25
//	Endpoint = vpn.example.com:51820
//
// The file contains the client's private key; treat it as a secret.
type ClientConfig struct {
	Interface ClientInterface
	Peers     []ClientPeer
}

// ClientInterface is the [Interface] section of a ClientConfig.
type ClientInterface struct {
	PrivateKey Key
	Addresses  []netip.Prefix // "Address"; the host part is kept (10.8.0.2/24)
	DNS        []netip.Addr   // DNS servers
	DNSSearch  []string       // search domains, written after the servers on the DNS line
	MTU        int            // 0 = not written
	ListenPort uint16         // 0 = not written (client picks a random port)
}

// ClientPeer is a [Peer] section of a ClientConfig, usually the server.
type ClientPeer struct {
	PublicKey           Key
	PresharedKey        *Key           // nil = not written
	AllowedIPs          []netip.Prefix // networks; host bits are cleared (10.8.0.7/24 -> 10.8.0.0/24)
	Endpoint            string         // "host:port"; host may be a DNS name or an IP ("[::1]:51820")
	PersistentKeepalive *time.Duration // whole seconds, 0..65535; nil = not written, 0 = "0"
}

// MarshalText validates the configuration and renders it in wg-quick format.
// Invalid input returns an error wrapping ErrInvalidConfig.
func (c ClientConfig) MarshalText() ([]byte, error) {
	if c.Interface.PrivateKey.IsZero() {
		return nil, invalid("Interface.PrivateKey: zero key")
	}
	if c.Interface.MTU < 0 {
		return nil, invalid("Interface.MTU: %d is negative", c.Interface.MTU)
	}
	if len(c.Peers) == 0 {
		return nil, invalid("Peers: at least one peer is required")
	}

	var b bytes.Buffer
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.Interface.PrivateKey)

	addrs := make([]string, 0, len(c.Interface.Addresses))
	for i, p := range c.Interface.Addresses {
		if !p.IsValid() {
			return nil, invalid("Interface.Addresses[%d]: invalid prefix", i)
		}
		addrs = append(addrs, p.String())
	}
	writeList(&b, "Address", addrs)

	dns := make([]string, 0, len(c.Interface.DNS)+len(c.Interface.DNSSearch))
	for i, a := range c.Interface.DNS {
		if !a.IsValid() {
			return nil, invalid("Interface.DNS[%d]: invalid address", i)
		}
		dns = append(dns, a.String())
	}
	for i, d := range c.Interface.DNSSearch {
		if d == "" || strings.ContainsAny(d, ", \t\r\n#") || hasControl(d) {
			return nil, invalid("Interface.DNSSearch[%d]: invalid domain %q", i, d)
		}
		dns = append(dns, d)
	}
	writeList(&b, "DNS", dns)

	if c.Interface.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.Interface.MTU)
	}
	if c.Interface.ListenPort != 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", c.Interface.ListenPort)
	}

	for i, p := range c.Peers {
		if err := writePeer(&b, p); err != nil {
			return nil, fmt.Errorf("Peers[%d]: %w", i, err)
		}
	}
	return b.Bytes(), nil
}

// String renders the configuration, or returns "" if it is invalid.
func (c ClientConfig) String() string {
	b, err := c.MarshalText()
	if err != nil {
		return ""
	}
	return string(b)
}

func writePeer(b *bytes.Buffer, p ClientPeer) error {
	if p.PublicKey.IsZero() {
		return invalid("PublicKey: zero key")
	}
	allowed := make([]string, 0, len(p.AllowedIPs))
	for i, pfx := range p.AllowedIPs {
		if !pfx.IsValid() {
			return invalid("AllowedIPs[%d]: invalid prefix", i)
		}
		allowed = append(allowed, pfx.Masked().String())
	}
	if p.Endpoint != "" {
		if err := checkEndpoint(p.Endpoint); err != nil {
			return err
		}
	}
	var keepalive string
	if p.PersistentKeepalive != nil {
		ka := *p.PersistentKeepalive
		if ka < 0 || ka > 65535*time.Second || ka%time.Second != 0 {
			return invalid("PersistentKeepalive: %v must be whole seconds in 0..65535s", ka)
		}
		keepalive = strconv.FormatInt(int64(ka/time.Second), 10)
	}

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(b, "PublicKey = %s\n", p.PublicKey)
	if p.PresharedKey != nil {
		fmt.Fprintf(b, "PresharedKey = %s\n", *p.PresharedKey)
	}
	writeList(b, "AllowedIPs", allowed)
	if keepalive != "" {
		fmt.Fprintf(b, "PersistentKeepalive = %s\n", keepalive)
	}
	if p.Endpoint != "" {
		fmt.Fprintf(b, "Endpoint = %s\n", p.Endpoint)
	}
	return nil
}

// checkEndpoint accepts "host:port" with a non-empty host and port 1..65535,
// and rejects anything that could break out of the line in the file.
func checkEndpoint(ep string) error {
	if hasControl(ep) || strings.ContainsAny(ep, " \t#,") {
		return invalid("Endpoint: invalid characters in %q", ep)
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil || host == "" {
		return invalid("Endpoint: %q is not host:port", ep)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return invalid("Endpoint: invalid port in %q", ep)
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func writeList(b *bytes.Buffer, key string, vals []string) {
	if len(vals) > 0 {
		fmt.Fprintf(b, "%s = %s\n", key, strings.Join(vals, ", "))
	}
}
