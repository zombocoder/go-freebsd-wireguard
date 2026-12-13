package wireguard

import (
	"fmt"
	"time"

	"github.com/zombocoder/go-freebsd-wireguard/internal/native"
)

// infoFromNative converts kernel data to a DeviceInfo, dropping all secrets.
func infoFromNative(name string, d *native.DeviceData) DeviceInfo {
	info := DeviceInfo{Name: name}
	if d.PublicKey != nil {
		info.PublicKey = Key(*d.PublicKey)
	}
	if d.ListenPort != nil {
		info.ListenPort = *d.ListenPort
	}
	if d.UserCookie != nil {
		info.UserCookie = *d.UserCookie
	}
	for _, np := range d.Peers {
		p := Peer{
			PublicKey:     Key(np.PublicKey),
			LastHandshake: np.LastHandshake,
			RxBytes:       np.RxBytes,
			TxBytes:       np.TxBytes,
		}
		if np.Endpoint != nil {
			p.Endpoint = *np.Endpoint
		}
		if np.Keepalive != nil {
			p.PersistentKeepaliveInterval = time.Duration(*np.Keepalive) * time.Second
		}
		for _, a := range np.AllowedIPs {
			p.AllowedIPs = append(p.AllowedIPs, a.Prefix)
		}
		info.Peers = append(info.Peers, p)
	}
	return info
}

// secretsFromNative extracts the private and preshared keys from kernel data.
// For privileged callers wg(4) always sends the private key (if one is set)
// and a preshared-key field for every peer (all zero if unset). A public key
// without the private key, or a peer without the preshared-key field, means
// the caller lacked the privilege to read secrets.
func secretsFromNative(d *native.DeviceData) (Secrets, error) {
	if d.PrivateKey == nil && (d.PublicKey != nil || anyPeerLacksPSK(d)) {
		return Secrets{}, fmt.Errorf("reading secrets: %w", ErrPermission)
	}
	s := Secrets{PresharedKeys: map[Key]PresharedKey{}}
	if d.PrivateKey != nil {
		s.PrivateKey = PrivateKey(*d.PrivateKey)
	}
	for _, p := range d.Peers {
		if p.PresharedKey != nil && *p.PresharedKey != ([32]byte{}) {
			s.PresharedKeys[Key(p.PublicKey)] = PresharedKey(*p.PresharedKey)
		}
	}
	return s, nil
}

func anyPeerLacksPSK(d *native.DeviceData) bool {
	for _, p := range d.Peers {
		if p.PresharedKey == nil {
			return true
		}
	}
	return false
}
