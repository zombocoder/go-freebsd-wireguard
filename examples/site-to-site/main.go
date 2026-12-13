//go:build freebsd

// site-to-site sets up one end of a WireGuard site-to-site tunnel: it creates
// the interface, configures the key, port and one peer, assigns the tunnel
// address and routes the remote subnet through the tunnel. Run as root.
//
//	site-to-site -iface wg0 -key-file /etc/wg0.key -port 51820 \
//	  -address 10.99.0.1/24 -peer-pubkey <base64> -peer-endpoint 192.0.2.1:51820 \
//	  -remote-subnet 192.168.20.0/24 -gateway 10.99.0.2
//
// The peer's tunnel address (-gateway) is added to the peer's allowed IPs so
// the next hop itself is reachable through the tunnel.
//
// -key-file names a file holding the local private key in base64 (as
// written by wg genkey; mode 0600), or - for stdin. A key is never taken
// from the command line, where ps(1) shows it. Without -key-file a new
// private key is generated and its public key printed.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/zombocoder/go-freebsd-ifc/ip"
	"github.com/zombocoder/go-freebsd-ifc/route"
	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func main() {
	iface := flag.String("iface", "wg0", "interface name")
	keyFile := flag.String("key-file", "", "file with the local private key in base64, or - for stdin; generated if empty")
	port := flag.Uint("port", 51820, "UDP listen port")
	address := flag.String("address", "10.99.0.1/24", "tunnel address of this side (CIDR)")
	peerPub := flag.String("peer-pubkey", "", "remote public key (base64)")
	peerEndpoint := flag.String("peer-endpoint", "", "remote endpoint ip:port")
	remote := flag.String("remote-subnet", "", "remote subnet to route through the tunnel (CIDR)")
	gateway := flag.String("gateway", "", "tunnel address of the peer, used as next hop (must be inside -address)")
	flag.Parse()
	if *port == 0 || *port > 65535 {
		log.Fatalf("-port %d out of range 1..65535", *port)
	}

	var priv wireguard.PrivateKey
	var err error
	switch *keyFile {
	case "":
		priv, err = wireguard.GeneratePrivateKey()
	case "-":
		var b []byte
		if b, err = io.ReadAll(io.LimitReader(os.Stdin, 1024)); err == nil {
			priv, err = wireguard.ParsePrivateKey(strings.TrimSpace(string(b)))
		}
	default:
		var b []byte
		if b, err = os.ReadFile(*keyFile); err == nil {
			priv, err = wireguard.ParsePrivateKey(strings.TrimSpace(string(b)))
		}
	}
	if err != nil {
		log.Fatal(err)
	}
	pub, err := wireguard.ParseKey(*peerPub)
	if err != nil {
		log.Fatal(err)
	}
	ep, err := netip.ParseAddrPort(*peerEndpoint)
	if err != nil {
		log.Fatal(err)
	}
	// Parsed once with netip; the go-freebsd-ifc route API takes net types.
	remoteNet, err := netip.ParsePrefix(*remote)
	if err != nil {
		log.Fatal(err)
	}
	remoteNet = remoteNet.Masked()
	gwAddr, err := netip.ParseAddr(*gateway)
	if err != nil {
		log.Fatalf("invalid -gateway %q: %v", *gateway, err)
	}
	gwAddr = gwAddr.Unmap()
	if !remoteNet.Addr().Is4() || !gwAddr.Is4() {
		log.Fatal("-remote-subnet and -gateway must be IPv4 (the route is added with AddRoute4)")
	}
	gwPrefix := netip.PrefixFrom(gwAddr, gwAddr.BitLen())
	dst := &net.IPNet{
		IP:   net.IP(remoteNet.Addr().AsSlice()),
		Mask: net.CIDRMask(remoteNet.Bits(), remoteNet.Addr().BitLen()),
	}
	gw := net.IP(gwAddr.AsSlice())
	local, localNet, err := net.ParseCIDR(*address)
	if err != nil {
		log.Fatal(err)
	}

	dev, err := wireguard.Create(*iface)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close()
	fail := func(err error) {
		_ = dev.Destroy()
		log.Fatal(err)
	}

	lp := uint16(*port)
	ka := 25 * time.Second
	err = dev.Configure(wireguard.Config{
		PrivateKey: &priv,
		ListenPort: &lp,
		Peers: []wireguard.PeerConfig{{
			PublicKey:                   pub,
			Endpoint:                    &ep,
			PersistentKeepaliveInterval: &ka,
			AllowedIPs:                  []netip.Prefix{remoteNet, gwPrefix},
		}},
	})
	if err != nil {
		fail(err)
	}
	if err := ip.Add4(*iface, local, localNet.Mask); err != nil {
		fail(err)
	}
	if err := dev.Up(); err != nil {
		fail(err)
	}
	if err := route.AddRoute4(dst, gw, *iface); err != nil {
		fail(err)
	}
	fmt.Printf("%s up; local public key %s\nrouting %s through the tunnel\n", *iface, priv.PublicKey(), remoteNet)
}
