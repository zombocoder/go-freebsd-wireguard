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
	"strings"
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
	allowed := flag.String("allowed", "0.0.0.0/0", "comma-separated AllowedIPs for the client, i.e. what it sends through the tunnel")
	out := flag.String("out", "", "also write the client config to this file (replaced, mode 0600, owned by root)")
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
	var allowedPfx []netip.Prefix
	for _, s := range strings.Split(*allowed, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			log.Fatalf("-allowed: %v", err)
		}
		allowedPfx = append(allowedPfx, p)
	}

	uplink, uplinkIP, routeErr := defaultRouteInterface()
	if *endpoint == "" {
		if routeErr != nil {
			log.Fatalf("find default-route interface (or pass -endpoint): %v", routeErr)
		}
		*endpoint = netip.AddrPortFrom(uplinkIP, uint16(*port)).String()
	}
	if routeErr != nil {
		uplink = "<uplink>"
	}

	serverKey := must(wireguard.GeneratePrivateKey())
	clientKey := must(wireguard.GeneratePrivateKey())
	psk := must(wireguard.GeneratePresharedKey())

	// Build and validate the client config before touching the kernel, so
	// bad flags never leave a half-configured interface behind.
	keepalive := 25 * time.Second
	cc := wireguard.ClientConfig{
		Interface: wireguard.ClientInterface{
			PrivateKey: clientKey,
			Addresses:  []netip.Prefix{netip.PrefixFrom(clientIP, 32)},
		},
		Peers: []wireguard.ClientPeer{{
			PublicKey:           serverKey.PublicKey(),
			PresharedKey:        &psk,
			AllowedIPs:          allowedPfx,
			PersistentKeepalive: &keepalive,
			Endpoint:            *endpoint,
		}},
	}
	if *dns != "" {
		a, err := netip.ParseAddr(*dns)
		if err != nil {
			log.Fatalf("-dns: %v", err)
		}
		cc.Interface.DNS = []netip.Addr{a}
	}
	conf, err := cc.MarshalText()
	if err != nil {
		log.Fatalf("client config: %v", err)
	}

	// Register before Create so Ctrl-C or a closed ssh session during setup
	// still destroys the interface.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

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

	select {
	case <-sig:
		cleanup()
		return
	default:
	}
	if *out != "" {
		if err := writeSecretFile(*out, conf); err != nil {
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
	needNAT := false
	for _, p := range allowedPfx {
		if !p.Addr().Is4() {
			fmt.Printf("\nnote: this example only gives the client IPv4; %s needs IPv6 on %s and NAT66/routing set up by you\n", p, dev.Name())
		} else if !sub.Contains(p.Addr()) || p.Bits() < sub.Bits() {
			needNAT = true
		}
	}
	if needNAT {
		printNATHelp(sub, uplink, lp)
	}
	fmt.Printf("from the client try: ping %s\nCtrl-C to stop\n", serverIP)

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
func printNATHelp(sub netip.Prefix, uplink string, port uint16) {
	fmt.Printf(`
The client sends traffic outside %[1]s through the tunnel. For it to reach
the network, enable IPv4 forwarding and NAT on this host, e.g. with pf:

  sysctl net.inet.ip.forwarding=1
  echo 'nat on %[2]s inet from %[1]s to any -> (%[2]s)' >> /etc/pf.conf
  kldload -n pf
  pfctl -f /etc/pf.conf -e

(If pf.conf already has rules, put the nat line in its translation section
and make sure UDP port %[3]d is allowed in. To keep this after a reboot:
sysrc gateway_enable=YES pf_enable=YES.)

`, sub, uplink, port)
}

// writeSecretFile replaces path with a new 0600 file holding data. Removing
// first means an existing world-readable file or a symlink is never reused.
func writeSecretFile(path string, data []byte) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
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
