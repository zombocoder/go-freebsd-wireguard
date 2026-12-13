//go:build freebsd

// inspect prints a WireGuard interface like wg-show(8). It works unprivileged;
// with -secrets (root only) it also prints the private and preshared keys.
package main

import (
	"flag"
	"fmt"
	"log"
	"time"

	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func main() {
	iface := flag.String("iface", "wg0", "interface name")
	secrets := flag.Bool("secrets", false, "also print private and preshared keys (requires root)")
	flag.Parse()

	dev, err := wireguard.Open(*iface)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close()

	info, err := dev.Info()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("interface: %s\n  public key: %s\n  listening port: %d\n", info.Name, info.PublicKey, info.ListenPort)
	if info.UserCookie != 0 {
		fmt.Printf("  user cookie: %d\n", info.UserCookie)
	}

	var sec wireguard.Secrets
	if *secrets {
		if sec, err = dev.Secrets(); err != nil {
			log.Fatal(err)
		}
		// Revealed on purpose (-secrets); fmt alone would print it redacted.
		fmt.Printf("  private key: %s\n", sec.PrivateKey.Base64())
	}

	for _, p := range info.Peers {
		fmt.Printf("\npeer: %s\n", p.PublicKey)
		if psk, ok := sec.PresharedKeys[p.PublicKey]; ok {
			fmt.Printf("  preshared key: %s\n", psk.Base64())
		}
		if p.Endpoint.IsValid() {
			fmt.Printf("  endpoint: %s\n", p.Endpoint)
		}
		fmt.Printf("  allowed ips: %v\n", p.AllowedIPs)
		if p.LastHandshake.IsZero() {
			fmt.Println("  latest handshake: never")
		} else {
			fmt.Printf("  latest handshake: %s ago\n", time.Since(p.LastHandshake).Round(time.Second))
		}
		fmt.Printf("  transfer: %d B received, %d B sent\n", p.RxBytes, p.TxBytes)
		if p.PersistentKeepaliveInterval != 0 {
			fmt.Printf("  persistent keepalive: every %s\n", p.PersistentKeepaliveInterval)
		}
	}
}
