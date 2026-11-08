// Package native holds the plain data types exchanged with the FreeBSD
// wg(4) ioctl layer. This file does not import C.
package native

import (
	"net/netip"
	"time"
)

// AllowedIP is one allowed-ip entry of a peer; Remove deletes it.
type AllowedIP struct {
	Prefix netip.Prefix
	Remove bool
}

// PeerData is a peer as set on or read from the kernel.
type PeerData struct {
	PublicKey         [32]byte
	Remove            bool
	PresharedKey      *[32]byte
	Endpoint          *netip.AddrPort
	Keepalive         *uint16 // seconds
	ReplaceAllowedIPs bool
	AllowedIPs        []AllowedIP

	// Get only.
	LastHandshake time.Time
	RxBytes       uint64
	TxBytes       uint64
}

// DeviceData is a device as set on or read from the kernel.
type DeviceData struct {
	PrivateKey   *[32]byte
	PublicKey    *[32]byte // get only
	ListenPort   *uint16
	UserCookie   *uint32
	ReplacePeers bool
	Peers        []PeerData
}
