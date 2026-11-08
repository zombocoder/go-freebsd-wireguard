//go:build freebsd

// create makes a WireGuard interface, generates a private key, sets a listen
// port, brings the interface up and prints the public key. Run as root.
package main

import (
	"flag"
	"fmt"
	"log"

	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func main() {
	name := flag.String("iface", "wg0", "interface name")
	port := flag.Uint("port", 51820, "UDP listen port")
	flag.Parse()

	priv, err := wireguard.GeneratePrivateKey()
	if err != nil {
		log.Fatal(err)
	}
	dev, err := wireguard.Create(*name)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close()

	lp := uint16(*port)
	if err := dev.Configure(wireguard.Config{PrivateKey: &priv, ListenPort: &lp}); err != nil {
		_ = dev.Destroy()
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		_ = dev.Destroy()
		log.Fatal(err)
	}
	fmt.Printf("%s up, listening on UDP %d\npublic key: %s\n", dev.Name(), lp, priv.PublicKey())
}
