//go:build e2e && freebsd

package e2e

import (
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

var counter atomic.Uint32

// nameBase keeps concurrent test processes from colliding on names.
var nameBase = uint32(os.Getpid()%900) * 100

func skipIfNotRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
}

// newDevice creates a uniquely named wg interface destroyed at test end.
func newDevice(t *testing.T) *wireguard.Device {
	t.Helper()
	skipIfNotRoot(t)
	name := fmt.Sprintf("wgt%d", nameBase+counter.Add(1))
	d, err := wireguard.Create(name)
	if err != nil {
		t.Fatalf("Create(%s): %v", name, err)
	}
	t.Cleanup(func() { _ = wireguard.Destroy(name) })
	return d
}

func mustKey(t *testing.T) wireguard.Key {
	t.Helper()
	k, err := wireguard.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
