//go:build e2e && freebsd

package e2e

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"

	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

var counter atomic.Uint32

// nameBase keeps concurrent test processes from colliding on names. Units
// start at 4000 (clear of real wg0, wg1, ...) and stay below the kernel's
// IF_MAXUNIT (32767), above which clone create fails with ENOSPC.
var nameBase = 4000 + uint32(os.Getpid()%280)*100

func skipIfNotRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
}

// uniqueName returns prefix followed by a number unique to this test process.
func uniqueName(prefix string) string {
	return fmt.Sprintf("%s%d", prefix, nameBase+counter.Add(1))
}

// freeUDPPort returns a currently unused UDP port. It probes the wildcard
// address on both families, like wg(4) binds. The port is released before
// returning, so another process could take it meanwhile; that is acceptable
// for tests.
func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatalf("pick free UDP port: %v", err)
	}
	port := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	if err := c.Close(); err != nil {
		t.Fatalf("pick free UDP port: %v", err)
	}
	return port
}

// newDevice creates a uniquely named wg interface destroyed at test end.
func newDevice(t *testing.T) *wireguard.Device {
	t.Helper()
	skipIfNotRoot(t)
	name := uniqueName("wgt")
	d, err := wireguard.Create(name)
	if err != nil {
		t.Fatalf("Create(%s): %v", name, err)
	}
	t.Cleanup(func() { _ = wireguard.Destroy(name) })
	return d
}

func mustKey(t *testing.T) wireguard.PrivateKey {
	t.Helper()
	k, err := wireguard.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustPSK(t *testing.T) wireguard.PresharedKey {
	t.Helper()
	k, err := wireguard.GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
