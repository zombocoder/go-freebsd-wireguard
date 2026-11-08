//go:build freebsd

package native

/*
#cgo LDFLAGS: -lnv
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <netinet/in.h>
#include "bridge.h"
*/
import "C"

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// ifNameSize is IFNAMSIZ including the terminating NUL.
const ifNameSize = 16

func cName(ifname string) (*C.char, error) {
	if len(ifname) >= ifNameSize {
		return nil, syscall.ENAMETOOLONG
	}
	if ifname == "" || strings.IndexByte(ifname, 0) >= 0 {
		return nil, syscall.EINVAL
	}
	return C.CString(ifname), nil
}

func errnoErr(rc C.int) error {
	if rc == 0 {
		return nil
	}
	return syscall.Errno(rc)
}

// Set applies d to ifname with exactly one SIOCSWG. Kernel failures are
// returned as bare syscall.Errno values.
func Set(ifname string, d *DeviceData) error {
	if d == nil {
		return syscall.EINVAL
	}
	name, err := cName(ifname)
	if err != nil {
		return err
	}
	defer C.free(unsafe.Pointer(name))

	// The C structs live in C memory (they hold pointers, which cgo forbids
	// in Go memory passed to C). wgb_free zeroes all key material.
	cd := (*C.struct_wgb_device)(C.calloc(1, C.sizeof_struct_wgb_device))
	if cd == nil {
		return syscall.ENOMEM
	}
	defer C.wgb_free(cd)
	if err := fillDevice(cd, d); err != nil {
		return err
	}
	return errnoErr(C.wgb_set(name, cd))
}

func fillDevice(cd *C.struct_wgb_device, d *DeviceData) error {
	if d.PrivateKey != nil {
		cd.has_privkey = 1
		copyKey(&cd.privkey, d.PrivateKey)
	}
	if d.ListenPort != nil {
		cd.has_port = 1
		cd.port = C.uint16_t(*d.ListenPort)
	}
	if d.UserCookie != nil {
		cd.has_cookie = 1
		cd.cookie = C.uint32_t(*d.UserCookie)
	}
	cd.replace_peers = cBool(d.ReplacePeers)
	if len(d.Peers) == 0 {
		return nil
	}
	cd.peers = (*C.struct_wgb_peer)(C.calloc(C.size_t(len(d.Peers)), C.sizeof_struct_wgb_peer))
	if cd.peers == nil {
		return syscall.ENOMEM
	}
	cd.npeers = C.size_t(len(d.Peers))
	peers := unsafe.Slice(cd.peers, len(d.Peers))
	for i := range d.Peers {
		if err := fillPeer(&peers[i], &d.Peers[i]); err != nil {
			return err
		}
	}
	return nil
}

func fillPeer(cp *C.struct_wgb_peer, p *PeerData) error {
	copyKey(&cp.pubkey, &p.PublicKey)
	cp.remove = cBool(p.Remove)
	cp.replace_aips = cBool(p.ReplaceAllowedIPs)
	if p.PresharedKey != nil {
		cp.has_psk = 1
		copyKey(&cp.psk, p.PresharedKey)
	}
	if p.Endpoint != nil {
		if err := putSockaddr(&cp.endpoint, *p.Endpoint); err != nil {
			return err
		}
		cp.has_endpoint = 1
	}
	if p.Keepalive != nil {
		cp.has_keepalive = 1
		cp.keepalive = C.uint16_t(*p.Keepalive)
	}
	if len(p.AllowedIPs) == 0 {
		return nil
	}
	cp.aips = (*C.struct_wgb_aip)(C.calloc(C.size_t(len(p.AllowedIPs)), C.sizeof_struct_wgb_aip))
	if cp.aips == nil {
		return syscall.ENOMEM
	}
	cp.naips = C.size_t(len(p.AllowedIPs))
	aips := unsafe.Slice(cp.aips, len(p.AllowedIPs))
	for i, a := range p.AllowedIPs {
		pfx := a.Prefix
		if !pfx.IsValid() {
			return syscall.EINVAL
		}
		addr := (*[16]byte)(unsafe.Pointer(&aips[i].addr))
		if pfx.Addr().Is4() {
			aips[i].family = C.AF_INET
			a4 := pfx.Addr().As4()
			copy(addr[:], a4[:])
		} else {
			aips[i].family = C.AF_INET6
			*addr = pfx.Addr().As16()
		}
		aips[i].cidr = C.uint8_t(pfx.Bits())
		aips[i].remove = cBool(a.Remove)
	}
	return nil
}

// putSockaddr encodes ap as a sockaddr_in (IPv4) or sockaddr_in6, with
// sin_len set and the port in network byte order.
func putSockaddr(ss *C.struct_sockaddr_storage, ap netip.AddrPort) error {
	addr := ap.Addr()
	if !addr.IsValid() {
		return syscall.EINVAL
	}
	port := ap.Port()
	if addr.Is4() {
		sa := (*C.struct_sockaddr_in)(unsafe.Pointer(ss))
		sa.sin_len = C.sizeof_struct_sockaddr_in
		sa.sin_family = C.AF_INET
		putPort(unsafe.Pointer(&sa.sin_port), port)
		a4 := addr.As4()
		*(*[4]byte)(unsafe.Pointer(&sa.sin_addr)) = a4
		return nil
	}
	sa := (*C.struct_sockaddr_in6)(unsafe.Pointer(ss))
	sa.sin6_len = C.sizeof_struct_sockaddr_in6
	sa.sin6_family = C.AF_INET6
	putPort(unsafe.Pointer(&sa.sin6_port), port)
	*(*[16]byte)(unsafe.Pointer(&sa.sin6_addr)) = addr.As16()
	if zone := addr.Zone(); zone != "" {
		idx, err := zoneIndex(zone)
		if err != nil {
			return err
		}
		sa.sin6_scope_id = C.uint32_t(idx)
	}
	return nil
}

func zoneIndex(zone string) (int, error) {
	if ifi, err := net.InterfaceByName(zone); err == nil {
		return ifi.Index, nil
	}
	if n, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return int(n), nil
	}
	return 0, syscall.EINVAL
}

func putPort(p unsafe.Pointer, port uint16) {
	b := (*[2]byte)(p)
	b[0], b[1] = byte(port>>8), byte(port)
}

func getPort(p unsafe.Pointer) uint16 {
	b := (*[2]byte)(p)
	return uint16(b[0])<<8 | uint16(b[1])
}

// getSockaddr decodes a kernel endpoint; ok is false for an unset endpoint.
func getSockaddr(ss *C.struct_sockaddr_storage) (netip.AddrPort, bool) {
	switch ss.ss_family {
	case C.AF_INET:
		sa := (*C.struct_sockaddr_in)(unsafe.Pointer(ss))
		a := netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(&sa.sin_addr)))
		return netip.AddrPortFrom(a, getPort(unsafe.Pointer(&sa.sin_port))), true
	case C.AF_INET6:
		sa := (*C.struct_sockaddr_in6)(unsafe.Pointer(ss))
		a := netip.AddrFrom16(*(*[16]byte)(unsafe.Pointer(&sa.sin6_addr)))
		if id := int(sa.sin6_scope_id); id != 0 {
			zone := strconv.Itoa(id)
			if ifi, err := net.InterfaceByIndex(id); err == nil {
				zone = ifi.Name
			}
			a = a.WithZone(zone)
		}
		return netip.AddrPortFrom(a, getPort(unsafe.Pointer(&sa.sin6_port))), true
	}
	return netip.AddrPort{}, false
}

// Get reads the configuration of ifname with SIOCGWG (size probe, retried on
// ENOSPC). With withSecrets false the private and preshared keys are never
// copied out of C memory: PrivateKey and every PresharedKey are nil. With
// withSecrets true they are present only for privileged callers (the kernel
// omits them otherwise).
func Get(ifname string, withSecrets bool) (*DeviceData, error) {
	name, err := cName(ifname)
	if err != nil {
		return nil, err
	}
	defer C.free(unsafe.Pointer(name))

	var cd *C.struct_wgb_device
	if rc := C.wgb_get(name, cBool(withSecrets), &cd); rc != 0 {
		return nil, syscall.Errno(rc)
	}
	defer C.wgb_free(cd)
	return convertDevice(cd), nil
}

// decode parses a packed SIOCGWG reply as Get does; used by tests to feed
// replies the kernel would never produce.
func decode(packed []byte, withSecrets bool) (*DeviceData, error) {
	if len(packed) == 0 {
		return nil, syscall.EBADMSG
	}
	buf := C.CBytes(packed)
	defer func() {
		C.explicit_bzero(buf, C.size_t(len(packed)))
		C.free(buf)
	}()
	var cd *C.struct_wgb_device
	if rc := C.wgb_decode(buf, C.size_t(len(packed)), cBool(withSecrets), &cd); rc != 0 {
		return nil, syscall.Errno(rc)
	}
	defer C.wgb_free(cd)
	return convertDevice(cd), nil
}

// Probe reports whether ifname is a wg(4) interface with a size-only SIOCGWG:
// no configuration (and so no key material) is copied out of the kernel. It
// returns nil for a wg(4) interface and the kernel's bare syscall.Errno
// otherwise (ENXIO for a missing interface; EINVAL, ENOTTY or EOPNOTSUPP from
// drivers that do not know the ioctl).
func Probe(ifname string) error {
	name, err := cName(ifname)
	if err != nil {
		return err
	}
	defer C.free(unsafe.Pointer(name))
	return errnoErr(C.wgb_probe(name))
}

func convertDevice(cd *C.struct_wgb_device) *DeviceData {
	d := &DeviceData{}
	if cd.has_privkey != 0 {
		d.PrivateKey = goKey(&cd.privkey)
	}
	if cd.has_pubkey != 0 {
		d.PublicKey = goKey(&cd.pubkey)
	}
	if cd.has_port != 0 {
		v := uint16(cd.port)
		d.ListenPort = &v
	}
	if cd.has_cookie != 0 {
		v := uint32(cd.cookie)
		d.UserCookie = &v
	}
	if cd.npeers == 0 {
		return d
	}
	peers := unsafe.Slice(cd.peers, int(cd.npeers))
	d.Peers = make([]PeerData, len(peers))
	for i := range peers {
		convertPeer(&d.Peers[i], &peers[i])
	}
	return d
}

func convertPeer(p *PeerData, cp *C.struct_wgb_peer) {
	p.PublicKey = *goKey(&cp.pubkey)
	if cp.has_psk != 0 {
		p.PresharedKey = goKey(&cp.psk)
	}
	if cp.has_endpoint != 0 {
		if ap, ok := getSockaddr(&cp.endpoint); ok {
			p.Endpoint = &ap
		}
	}
	if cp.has_keepalive != 0 {
		v := uint16(cp.keepalive)
		p.Keepalive = &v
	}
	if cp.hs_sec != 0 || cp.hs_nsec != 0 {
		p.LastHandshake = time.Unix(int64(cp.hs_sec), int64(cp.hs_nsec))
	}
	p.RxBytes = uint64(cp.rx)
	p.TxBytes = uint64(cp.tx)
	if cp.naips == 0 {
		return
	}
	aips := unsafe.Slice(cp.aips, int(cp.naips))
	p.AllowedIPs = make([]AllowedIP, len(aips))
	for i := range aips {
		raw := (*[16]byte)(unsafe.Pointer(&aips[i].addr))
		var a netip.Addr
		if aips[i].family == C.AF_INET {
			a = netip.AddrFrom4([4]byte(raw[:4]))
		} else {
			a = netip.AddrFrom16(*raw)
		}
		p.AllowedIPs[i] = AllowedIP{Prefix: netip.PrefixFrom(a, int(aips[i].cidr))}
	}
}

// SetTunnelFIB sets the routing table used for the tunnel's outer packets
// (SIOCSTUNFIB).
func SetTunnelFIB(ifname string, fib int) error {
	name, err := cName(ifname)
	if err != nil {
		return err
	}
	defer C.free(unsafe.Pointer(name))
	return errnoErr(C.wgb_set_tunfib(name, C.int(fib)))
}

// TunnelFIB returns the routing table used for the tunnel's outer packets
// (SIOCGTUNFIB).
func TunnelFIB(ifname string) (int, error) {
	name, err := cName(ifname)
	if err != nil {
		return 0, err
	}
	defer C.free(unsafe.Pointer(name))
	var fib C.int
	if rc := C.wgb_get_tunfib(name, &fib); rc != 0 {
		return 0, syscall.Errno(rc)
	}
	return int(fib), nil
}

func copyKey(dst *[32]C.uint8_t, src *[32]byte) {
	*(*[32]byte)(unsafe.Pointer(dst)) = *src
}

func goKey(src *[32]C.uint8_t) *[32]byte {
	k := *(*[32]byte)(unsafe.Pointer(src))
	return &k
}

func cBool(b bool) C.int {
	if b {
		return 1
	}
	return 0
}
