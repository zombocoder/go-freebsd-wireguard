package wireguard

import (
	"sort"
	"sync/atomic"

	"github.com/zombocoder/go-freebsd-wireguard/internal/native"
)

// backend abstracts the kernel operations a Device needs. Implementations
// return bare syscall.Errno values where possible so OpError can classify them.
type backend interface {
	set(name string, d *native.DeviceData) error
	// get reads the configuration; private and preshared keys are included
	// only with withSecrets (and only for privileged callers).
	get(name string, withSecrets bool) (*native.DeviceData, error)
	setUp(name string, up bool) error
	setMTU(name string, mtu int) error
	destroy(name string) error
	setTunnelFIB(name string, fib int) error
	tunnelFIB(name string) (int, error)
}

// Device is a handle to a WireGuard interface. It holds no kernel resources:
// every operation addresses the interface by name, so a Device is safe for
// concurrent use and stays valid across interface re-creation.
type Device struct {
	name   string
	b      backend
	closed atomic.Bool
}

// Name returns the interface name.
func (d *Device) Name() string { return d.name }

// Close marks the handle closed. It is idempotent and never touches the
// kernel; the interface itself is left in place.
func (d *Device) Close() error {
	d.closed.Store(true)
	return nil
}

// Destroy removes the interface from the system and closes the handle. Like
// the package-level Destroy it refuses an interface that is not (or no
// longer) wg(4), with the same limitation: the check and the destroy are two
// kernel calls, so a replacement made between them is not detected.
func (d *Device) Destroy() error {
	err := d.do("destroy", func() error { return d.b.destroy(d.name) })
	if err == nil {
		d.closed.Store(true)
	}
	return err
}

// Up brings the interface up.
func (d *Device) Up() error {
	return d.do("up", func() error { return d.b.setUp(d.name, true) })
}

// Down brings the interface down.
func (d *Device) Down() error {
	return d.do("down", func() error { return d.b.setUp(d.name, false) })
}

// SetMTU sets the interface MTU.
func (d *Device) SetMTU(mtu int) error {
	return d.do("set mtu", func() error { return d.b.setMTU(d.name, mtu) })
}

// SetTunnelFIB sets the routing table (FIB) used for the tunnel's UDP socket.
func (d *Device) SetTunnelFIB(fib int) error {
	return d.do("set tunnel fib", func() error { return d.b.setTunnelFIB(d.name, fib) })
}

// TunnelFIB returns the routing table (FIB) used for the tunnel's UDP socket.
func (d *Device) TunnelFIB() (int, error) {
	var fib int
	err := d.do("get tunnel fib", func() (err error) {
		fib, err = d.b.tunnelFIB(d.name)
		return err
	})
	return fib, err
}

// do runs f unless the handle is closed, wrapping any error in an OpError.
func (d *Device) do(op string, f func() error) error {
	if d.closed.Load() {
		return &OpError{Op: op, Iface: d.name, Err: ErrClosed}
	}
	if err := f(); err != nil {
		return &OpError{Op: op, Iface: d.name, Err: err}
	}
	return nil
}

// Configure applies a partial configuration with a single kernel call.
func (d *Device) Configure(cfg Config) error {
	return d.do("configure", func() error {
		nd, err := cfg.toNative()
		if err != nil {
			return err
		}
		return d.b.set(d.name, nd)
	})
}

// AddPeer adds a peer or updates it if it already exists (upsert). Fields left
// nil keep their current values. p.Remove must be false; use RemovePeer.
func (d *Device) AddPeer(p PeerConfig) error {
	return d.do("add peer", func() error {
		if p.Remove {
			return invalid("AddPeer: Remove must be false; use RemovePeer")
		}
		return d.set1(p)
	})
}

// RemovePeer removes the peer with the given public key. Removing an unknown
// peer is not an error.
func (d *Device) RemovePeer(pub Key) error {
	return d.do("remove peer", func() error {
		return d.set1(PeerConfig{PublicKey: pub, Remove: true})
	})
}

func (d *Device) set1(p PeerConfig) error {
	nd, err := Config{Peers: []PeerConfig{p}}.toNative()
	if err != nil {
		return err
	}
	return d.b.set(d.name, nd)
}

func (d *Device) read(op string) (DeviceInfo, error) {
	var info DeviceInfo
	err := d.do(op, func() error {
		nd, err := d.b.get(d.name, false)
		if err != nil {
			return err
		}
		info = infoFromNative(d.name, nd)
		return nil
	})
	if err != nil {
		return DeviceInfo{}, err
	}
	sort.Slice(info.Peers, func(i, j int) bool {
		return info.Peers[i].PublicKey.String() < info.Peers[j].PublicKey.String()
	})
	for i := range info.Peers {
		ips := info.Peers[i].AllowedIPs
		sort.Slice(ips, func(a, b int) bool {
			if c := ips[a].Addr().Compare(ips[b].Addr()); c != 0 {
				return c < 0
			}
			return ips[a].Bits() < ips[b].Bits()
		})
	}
	return info, nil
}

// Info returns the device configuration and its peers, without secrets.
func (d *Device) Info() (DeviceInfo, error) { return d.read("info") }

// Peers returns the configured peers sorted by public key.
func (d *Device) Peers() ([]Peer, error) {
	info, err := d.read("peers")
	return info.Peers, err
}

// Stats returns per-peer traffic counters and handshake times.
func (d *Device) Stats() ([]PeerStats, error) {
	peers, err := d.Peers()
	if err != nil {
		return nil, err
	}
	out := make([]PeerStats, len(peers))
	for i, p := range peers {
		out[i] = PeerStats{PublicKey: p.PublicKey, LastHandshake: p.LastHandshake, RxBytes: p.RxBytes, TxBytes: p.TxBytes}
	}
	return out, nil
}

// Secrets returns the private key and preshared keys. It requires privileges
// and otherwise fails with ErrPermission.
func (d *Device) Secrets() (Secrets, error) {
	var s Secrets
	err := d.do("secrets", func() error {
		nd, err := d.b.get(d.name, true)
		if err != nil {
			return err
		}
		s, err = secretsFromNative(nd)
		return err
	})
	return s, err
}
