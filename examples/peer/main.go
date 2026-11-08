//go:build freebsd

// peer adds, updates or removes a peer on an existing WireGuard interface.
// Run as root.
//
//	peer -iface wg0 -pubkey <base64> -allowed 10.0.0.2/32 -endpoint 192.0.2.1:51820 -keepalive 25
//	peer -iface wg0 -pubkey <base64> -remove
//
// -allowed replaces the peer's allowed IPs (ReplaceAllowedIPs); it does not
// add to the existing set.
package main

import (
	"flag"
	"log"
	"net/netip"
	"strings"

	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func main() {
	iface := flag.String("iface", "wg0", "interface name")
	pubkey := flag.String("pubkey", "", "peer public key (base64)")
	allowed := flag.String("allowed", "", "comma-separated allowed IPs (CIDR); replaces the peer's whole allowed-IP set")
	endpoint := flag.String("endpoint", "", "peer endpoint host:port (IP address)")
	keepalive := flag.Duration("keepalive", 0, "persistent keepalive, whole seconds (e.g. 25s)")
	remove := flag.Bool("remove", false, "remove the peer")
	flag.Parse()

	pub, err := wireguard.ParseKey(*pubkey)
	if err != nil {
		log.Fatal(err)
	}
	dev, err := wireguard.Open(*iface)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close()

	if *remove {
		if err := dev.RemovePeer(pub); err != nil {
			log.Fatal(err)
		}
		log.Printf("removed peer %s from %s", pub, *iface)
		return
	}

	pc := wireguard.PeerConfig{PublicKey: pub}
	if *allowed != "" {
		for _, s := range strings.Split(*allowed, ",") {
			pf, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				log.Fatal(err)
			}
			pc.AllowedIPs = append(pc.AllowedIPs, pf)
		}
		pc.ReplaceAllowedIPs = true
	}
	if *endpoint != "" {
		ap, err := netip.ParseAddrPort(*endpoint)
		if err != nil {
			log.Fatal(err)
		}
		pc.Endpoint = &ap
	}
	if *keepalive != 0 {
		pc.PersistentKeepaliveInterval = keepalive
	}
	if err := dev.AddPeer(pc); err != nil {
		log.Fatal(err)
	}
	log.Printf("configured peer %s on %s", pub, *iface)
}
