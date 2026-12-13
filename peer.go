package wireguard

import (
	"net/netip"
	"time"
)

// DeviceInfo describes a WireGuard interface. It never carries secrets; use
// Device.Secrets for those.
type DeviceInfo struct {
	Name       string
	PublicKey  Key // zero if no private key is set
	ListenPort uint16
	UserCookie uint32
	Peers      []Peer
}

// Peer describes a configured peer as reported by the kernel.
type Peer struct {
	PublicKey                   Key
	Endpoint                    netip.AddrPort
	AllowedIPs                  []netip.Prefix
	PersistentKeepaliveInterval time.Duration
	LastHandshake               time.Time // zero if no handshake has happened
	RxBytes, TxBytes            uint64
}

// PeerStats holds the traffic counters and handshake time of a peer.
type PeerStats struct {
	PublicKey        Key
	LastHandshake    time.Time
	RxBytes, TxBytes uint64
}

// Secrets holds the key material of an interface. Reading it requires
// privileges.
type Secrets struct {
	PrivateKey    PrivateKey
	PresharedKeys map[Key]PresharedKey // peer public key -> preshared key; zero PSKs omitted
}
