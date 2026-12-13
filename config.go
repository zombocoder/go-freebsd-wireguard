package wireguard

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/zombocoder/go-freebsd-wireguard/internal/native"
)

// Config is a partial device configuration. Nil fields are left unchanged.
type Config struct {
	PrivateKey   *PrivateKey
	ListenPort   *uint16
	UserCookie   *uint32
	ReplacePeers bool // remove all peers not listed in Peers
	// Peers to add, update or remove. Each PublicKey may appear only once.
	Peers []PeerConfig
}

// PeerConfig is a partial peer configuration. Nil fields are left unchanged.
type PeerConfig struct {
	PublicKey Key
	// Remove deletes the peer; no other field may be set.
	Remove       bool
	PresharedKey *PresharedKey
	// Endpoint is the peer's UDP address. An IPv4-mapped IPv6 address is
	// sent as plain IPv4; an IPv6 zone (fe80::1%em0) is kept and sent as the
	// scope id, so link-local endpoints work.
	Endpoint                    *netip.AddrPort
	PersistentKeepaliveInterval *time.Duration // whole seconds, 0..65535; 0 disables
	ReplaceAllowedIPs           bool           // replace instead of add to the existing set
	// AllowedIPs and RemoveAllowedIPs are masked to their network address;
	// duplicates (after masking) are dropped, and a prefix may not appear in
	// both lists.
	AllowedIPs       []netip.Prefix
	RemoveAllowedIPs []netip.Prefix
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidConfig, fmt.Sprintf(format, args...))
}

func (c Config) toNative() (*native.DeviceData, error) {
	d := &native.DeviceData{
		ListenPort:   c.ListenPort,
		UserCookie:   c.UserCookie,
		ReplacePeers: c.ReplacePeers,
	}
	if c.PrivateKey != nil {
		k := [32]byte(*c.PrivateKey)
		d.PrivateKey = &k
	}
	seen := make(map[Key]int, len(c.Peers))
	for i, pc := range c.Peers {
		if j, dup := seen[pc.PublicKey]; dup {
			return nil, invalid("Peers[%d]: duplicate PublicKey (same as Peers[%d])", i, j)
		}
		seen[pc.PublicKey] = i
		p, err := pc.toNative()
		if err != nil {
			return nil, fmt.Errorf("Peers[%d]: %w", i, err)
		}
		d.Peers = append(d.Peers, p)
	}
	return d, nil
}

func (p PeerConfig) toNative() (native.PeerData, error) {
	if p.PublicKey.IsZero() {
		return native.PeerData{}, invalid("PublicKey must not be zero")
	}
	out := native.PeerData{PublicKey: p.PublicKey, Remove: p.Remove, ReplaceAllowedIPs: p.ReplaceAllowedIPs}

	if p.Remove {
		if p.PresharedKey != nil || p.Endpoint != nil || p.PersistentKeepaliveInterval != nil ||
			p.ReplaceAllowedIPs || len(p.AllowedIPs) > 0 || len(p.RemoveAllowedIPs) > 0 {
			return native.PeerData{}, invalid("Remove cannot be combined with other peer fields")
		}
		return out, nil
	}

	if p.PresharedKey != nil {
		k := [32]byte(*p.PresharedKey)
		out.PresharedKey = &k
	}

	if p.Endpoint != nil {
		ep := *p.Endpoint
		if !ep.IsValid() {
			return native.PeerData{}, invalid("Endpoint is not valid")
		}
		if ep.Port() == 0 {
			return native.PeerData{}, invalid("Endpoint port must not be 0")
		}
		// Unmap drops the zone only for IPv4-mapped addresses (IPv4 has none).
		ep = netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())
		out.Endpoint = &ep
	}

	if p.PersistentKeepaliveInterval != nil {
		d := *p.PersistentKeepaliveInterval
		switch {
		case d < 0:
			return native.PeerData{}, invalid("PersistentKeepaliveInterval must not be negative")
		case d%time.Second != 0:
			return native.PeerData{}, invalid("PersistentKeepaliveInterval must be whole seconds")
		case d/time.Second > 65535:
			return native.PeerData{}, invalid("PersistentKeepaliveInterval must be at most 65535s")
		}
		ka := uint16(d / time.Second)
		out.Keepalive = &ka
	}

	added := make(map[netip.Prefix]bool, len(p.AllowedIPs))
	for _, pf := range p.AllowedIPs {
		if !pf.IsValid() {
			return native.PeerData{}, invalid("AllowedIPs contains an invalid prefix")
		}
		pf = pf.Masked()
		if added[pf] {
			continue // duplicate after masking
		}
		added[pf] = true
		out.AllowedIPs = append(out.AllowedIPs, native.AllowedIP{Prefix: pf})
	}
	removed := make(map[netip.Prefix]bool, len(p.RemoveAllowedIPs))
	for _, pf := range p.RemoveAllowedIPs {
		if !pf.IsValid() {
			return native.PeerData{}, invalid("RemoveAllowedIPs contains an invalid prefix")
		}
		pf = pf.Masked()
		if added[pf] {
			return native.PeerData{}, invalid("prefix %v is in both AllowedIPs and RemoveAllowedIPs", pf)
		}
		if removed[pf] {
			continue // duplicate after masking
		}
		removed[pf] = true
		out.AllowedIPs = append(out.AllowedIPs, native.AllowedIP{Prefix: pf, Remove: true})
	}
	return out, nil
}
