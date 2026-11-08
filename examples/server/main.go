//go:build freebsd

// server is a minimal road-warrior WireGuard server for testing a client such
// as the WireGuard app on macOS, iOS or Android.
//
// It creates a wg interface, generates server and client keys, gives the
// server the first address of -subnet and the client the second, adds the
// client as a peer, brings the interface up and prints a client config to
// import. It then prints the peer's handshake and traffic every few seconds
// until interrupted, and destroys the interface on exit (unless -keep).
//
// It only configures WireGuard. If the client should reach anything beyond
// the server itself (e.g. -allowed 0.0.0.0/0), enable IPv4 forwarding and NAT
// yourself; the program prints the commands for pf.
//
// Run as root:
//
//	go run ./examples/server -out client.conf
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/zombocoder/go-freebsd-ifc/if"
	"github.com/zombocoder/go-freebsd-ifc/ip"
	"github.com/zombocoder/go-freebsd-ifc/route"
	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func main() {
	iface := flag.String("iface", "wg0", "WireGuard interface to create")
	port := flag.Uint("port", 51820, "UDP listen port")
	subnet := flag.String("subnet", "10.8.0.0/24", "tunnel subnet: server gets .1, client gets .2")
	endpoint := flag.String("endpoint", "", "host:port the client connects to (default: address of the default-route interface and -port)")
	dns := flag.String("dns", "1.1.1.1", "DNS server for the client (empty: none)")
	allowed := flag.String("allowed", "0.0.0.0/0", "AllowedIPs for the client, i.e. what it sends through the tunnel")
	out := flag.String("out", "", "also write the client config to this file (mode 0600)")
	keep := flag.Bool("keep", false, "keep the interface when exiting")
	flag.Parse()

	if *port == 0 || *port > 65535 {
		log.Fatalf("-port %d out of range 1..65535", *port)
	}
	sub, err := netip.ParsePrefix(*subnet)
	if err != nil || !sub.Addr().Is4() || sub.Bits() > 30 {
		log.Fatalf("-subnet %q: need an IPv4 prefix of /30 or larger", *subnet)
	}
	sub = sub.Masked()
	serverIP := sub.Addr().Next()
	clientIP := serverIP.Next()
	allowedPfx, err := netip.ParsePrefix(*allowed)
	if err != nil {
		log.Fatalf("-allowed: %v", err)
	}

	uplink, uplinkIP, err := defaultRouteInterface()
	if err != nil {
		log.Fatalf("find default-route interface: %v", err)
	}
	if *endpoint == "" {
		*endpoint = netip.AddrPortFrom(uplinkIP, uint16(*port)).String()
	}

	serverKey := must(wireguard.GeneratePrivateKey())
	clientKey := must(wireguard.GeneratePrivateKey())
	psk := must(wireguard.GeneratePresharedKey())

	dev, err := wireguard.Create(*iface)
	if err != nil {
		log.Fatal(err)
	}
	cleanup := func() {
		if *keep {
			log.Printf("-keep: leaving %s in place", dev.Name())
			return
		}
		if err := dev.Destroy(); err != nil {
			log.Printf("destroy %s: %v", dev.Name(), err)
		}
	}
	fail := func(format string, args ...any) {
		cleanup()
		log.Fatalf(format, args...)
	}

	lp := uint16(*port)
	if err := dev.Configure(wireguard.Config{PrivateKey: &serverKey, ListenPort: &lp}); err != nil {
		fail("configure: %v", err)
	}
	if err := dev.AddPeer(wireguard.PeerConfig{
		PublicKey:    clientKey.PublicKey(),
		PresharedKey: &psk,
		AllowedIPs:   []netip.Prefix{netip.PrefixFrom(clientIP, 32)},
	}); err != nil {
		fail("add peer: %v", err)
	}
	if err := ip.Add4(dev.Name(), serverIP.AsSlice(), net.CIDRMask(sub.Bits(), 32)); err != nil {
		fail("address: %v", err)
	}
	if err := dev.Up(); err != nil {
		fail("up: %v", err)
	}

	keepalive := 25 * time.Second
	cc := wireguard.ClientConfig{
		Interface: wireguard.ClientInterface{
			PrivateKey: clientKey,
			Addresses:  []netip.Prefix{netip.PrefixFrom(clientIP, 32)},
		},
		Peers: []wireguard.ClientPeer{{
			PublicKey:           serverKey.PublicKey(),
			PresharedKey:        &psk,
			AllowedIPs:          []netip.Prefix{allowedPfx},
			PersistentKeepalive: &keepalive,
			Endpoint:            *endpoint,
		}},
	}
	if *dns != "" {
		a, err := netip.ParseAddr(*dns)
		if err != nil {
			fail("-dns: %v", err)
		}
		cc.Interface.DNS = []netip.Addr{a}
	}
	conf, err := cc.MarshalText()
	if err != nil {
		fail("client config: %v", err)
	}
	if *out != "" {
		if err := os.WriteFile(*out, conf, 0o600); err != nil {
			fail("write %s: %v", *out, err)
		}
	}

	fmt.Printf("%s up: %s/%d, UDP %d\n", dev.Name(), serverIP, sub.Bits(), lp)
	fmt.Println("---- client config (import into the WireGuard app) ----")
	os.Stdout.Write(conf)
	fmt.Println("--------------------------------------------------------")
	if *out != "" {
		fmt.Printf("written to %s\n", *out)
	}
	if !sub.Contains(allowedPfx.Addr()) || allowedPfx.Bits() < sub.Bits() {
		printNATHelp(sub, uplink)
	}
	fmt.Printf("from the client try: ping %s\nCtrl-C to stop\n", serverIP)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-sig:
			fmt.Println()
			cleanup()
			return
		case <-tick.C:
			printStats(dev)
		}
	}
}

// printNATHelp explains what the user has to set up so that client traffic
// beyond the tunnel subnet reaches the network. This program does not touch
// forwarding or the firewall.
func printNATHelp(sub netip.Prefix, uplink string) {
	fmt.Printf(`
The client sends traffic outside %[1]s through the tunnel. For it to reach
the network, enable IPv4 forwarding and NAT on this host, e.g. with pf:

  sysctl net.inet.ip.forwarding=1
  echo 'nat on %[2]s inet from %[1]s to any -> (%[2]s)' >> /etc/pf.conf
  kldload -n pf
  pfctl -f /etc/pf.conf -e

(If pf.conf already has rules, put the nat line in its translation section.
To keep forwarding after a reboot: sysrc gateway_enable=YES pf_enable=YES.)

`, sub, uplink)
}

// defaultRouteInterface returns the interface of the IPv4 default route and
// its first IPv4 address.
func defaultRouteInterface() (string, netip.Addr, error) {
	routes, err := route.List4()
	if err != nil {
		return "", netip.Addr{}, err
	}
	for _, r := range routes {
		if ones, _ := r.Dst.Mask.Size(); ones != 0 || r.Iface == "" {
			continue
		}
		i, err := ifc.Get(r.Iface)
		if err != nil {
			return "", netip.Addr{}, err
		}
		for _, a := range i.Addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				v4, _ := netip.AddrFromSlice(n.IP.To4())
				return r.Iface, v4, nil
			}
		}
		return "", netip.Addr{}, fmt.Errorf("%s has no IPv4 address", r.Iface)
	}
	return "", netip.Addr{}, errors.New("no IPv4 default route")
}

func printStats(dev *wireguard.Device) {
	peers, err := dev.Peers()
	if err != nil {
		log.Printf("peers: %v", err)
		return
	}
	for _, p := range peers {
		hs := "never"
		if !p.LastHandshake.IsZero() {
			hs = time.Since(p.LastHandshake).Round(time.Second).String() + " ago"
		}
		ep := "-"
		if p.Endpoint.IsValid() {
			ep = p.Endpoint.String()
		}
		fmt.Printf("peer %s…  endpoint %s  handshake %s  rx %d B  tx %d B\n",
			p.PublicKey.String()[:8], ep, hs, p.RxBytes, p.TxBytes)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
