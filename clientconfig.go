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
// MarshalText is the one place the library writes key material, because
// producing that file is its purpose. Printing a ClientConfig with fmt
// shows the keys redacted.
type ClientConfig struct {
	Interface ClientInterface
	Peers     []ClientPeer
}

// ClientInterface is the [Interface] section of a ClientConfig.
type ClientInterface struct {
	PrivateKey PrivateKey
	Addresses  []netip.Prefix // "Address"; the host part is kept (10.8.0.2/24)
	DNS        []netip.Addr   // DNS servers; no IPv6 zone
	DNSSearch  []string       // search domains, written after the servers on the DNS line
	MTU        int            // 0 = not written; otherwise 576..65535
	ListenPort uint16         // 0 = not written (client picks a random port)
}

// ClientPeer is a [Peer] section of a ClientConfig, usually the server.
type ClientPeer struct {
	PublicKey           Key
	PresharedKey        *PresharedKey  // nil = not written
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
	if m := c.Interface.MTU; m != 0 && (m < 576 || m > 65535) {
		return nil, invalid("Interface.MTU: %d not in 576..65535", m)
	}
	if len(c.Peers) == 0 {
		return nil, invalid("Peers: at least one peer is required")
	}

	var b bytes.Buffer
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.Interface.PrivateKey.Base64())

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
		// A zone is free text that String() prints verbatim; it could break
		// out of the line (and a zoned DNS server is meaningless here).
		if a.Zone() != "" {
			return nil, invalid("Interface.DNS[%d]: IPv6 zone not allowed", i)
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

	self := c.Interface.PrivateKey.PublicKey()
	seen := make(map[Key]bool, len(c.Peers))
	for i, p := range c.Peers {
		if p.PublicKey == self {
			return nil, invalid("Peers[%d].PublicKey: is the interface's own public key", i)
		}
		if seen[p.PublicKey] {
			return nil, invalid("Peers[%d].PublicKey: duplicate peer", i)
		}
		seen[p.PublicKey] = true
		if err := writePeer(&b, p); err != nil {
			return nil, fmt.Errorf("Peers[%d]: %w", i, err)
		}
	}
	return b.Bytes(), nil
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
		fmt.Fprintf(b, "PresharedKey = %s\n", p.PresharedKey.Base64())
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
	if !isPort(port) {
		return invalid("Endpoint: invalid port in %q", ep)
	}
	return nil
}

// isPort reports whether s is a decimal port 1..65535 written with ASCII
// digits only and no leading zero.
func isPort(s string) bool {
	if s == "" || len(s) > 5 || s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, _ := strconv.Atoi(s)
	return n <= 65535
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
