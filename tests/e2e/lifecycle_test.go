//go:build e2e && freebsd

package e2e

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/zombocoder/go-freebsd-ifc/clone"
	ifc "github.com/zombocoder/go-freebsd-ifc/if"
	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func TestCreateOpenListDestroy(t *testing.T) {
	skipIfNotRoot(t)
	// A wgN name is created directly (no clone-and-rename).
	name := uniqueName("wg")
	d, err := wireguard.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wireguard.Destroy(name) })
	if d.Name() != name {
		t.Fatalf("Name() = %q", d.Name())
	}
	names, err := wireguard.List()
	if err != nil || !slices.Contains(names, name) {
		t.Fatalf("List = %v, %v", names, err)
	}
	if !slices.IsSorted(names) {
		t.Fatalf("List not sorted: %v", names)
	}
	if _, err := wireguard.Open(name); err != nil {
		t.Fatal(err)
	}
	if err := wireguard.Destroy(name); err != nil {
		t.Fatal(err)
	}
	if _, err := wireguard.Open(name); !errors.Is(err, wireguard.ErrNotFound) {
		t.Fatalf("Open after destroy = %v", err)
	}
	names, err = wireguard.List()
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(names, name) {
		t.Fatalf("List still has %s", name)
	}
}

func TestCreateCustomName(t *testing.T) {
	skipIfNotRoot(t)
	before, err := wireguard.List()
	if err != nil {
		t.Fatal(err)
	}
	const name = "vpntest0"
	d, err := wireguard.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wireguard.Destroy(name) })
	if d.Name() != name {
		t.Fatalf("Name() = %q", d.Name())
	}
	if _, err := ifc.Get(name); err != nil {
		t.Fatal(err)
	}
	if _, err := wireguard.Open(name); err != nil {
		t.Fatal(err)
	}
	after, err := wireguard.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range after {
		if n != name && !slices.Contains(before, n) {
			t.Fatalf("leftover interface %s (before %v, after %v)", n, before, after)
		}
	}
}

func TestCreateDuplicate(t *testing.T) {
	d := newDevice(t)
	if _, err := wireguard.Create(d.Name()); !errors.Is(err, wireguard.ErrExists) {
		t.Fatalf("duplicate Create = %v", err)
	}
}

func TestOpenNotWireGuard(t *testing.T) {
	skipIfNotRoot(t)
	if _, err := wireguard.Open("lo0"); !errors.Is(err, wireguard.ErrNotWireGuard) {
		t.Fatalf("Open(lo0) = %v", err)
	}
	names, err := wireguard.List()
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(names, "lo0") {
		t.Fatal("List contains lo0")
	}
}

func TestUpDownMTU(t *testing.T) {
	d := newDevice(t)
	get := func() *ifc.Interface {
		i, err := ifc.Get(d.Name())
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	if !get().Flags.IsUp() {
		t.Fatal("not up")
	}
	if err := d.SetMTU(1380); err != nil {
		t.Fatal(err)
	}
	if got := get().MTU; got != 1380 {
		t.Fatalf("MTU = %d", got)
	}
	for _, bad := range []int{0, 100000} {
		if err := d.SetMTU(bad); !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("SetMTU(%d) = %v, want EINVAL", bad, err)
		}
	}
	if err := d.Down(); err != nil {
		t.Fatal(err)
	}
	if get().Flags.IsUp() {
		t.Fatal("still up")
	}
}

func TestTunnelFIB(t *testing.T) {
	d := newDevice(t)
	if err := d.SetTunnelFIB(0); err != nil {
		t.Fatal(err)
	}
	if fib, err := d.TunnelFIB(); err != nil || fib != 0 {
		t.Fatalf("TunnelFIB = %d, %v", fib, err)
	}
}

func TestUseAfterCloseAndDestroy(t *testing.T) {
	d := newDevice(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); !errors.Is(err, wireguard.ErrClosed) {
		t.Fatalf("Up after Close = %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}

	d2, err := wireguard.Open(d.Name())
	if err != nil {
		t.Fatal(err)
	}
	if err := wireguard.Destroy(d.Name()); err != nil {
		t.Fatal(err)
	}
	if err := d2.Up(); !errors.Is(err, wireguard.ErrNotFound) {
		t.Fatalf("Up after external destroy = %v", err)
	}
	if _, err := d2.Info(); !errors.Is(err, wireguard.ErrNotFound) {
		t.Fatalf("Info after external destroy = %v", err)
	}
}

func TestDeviceDestroy(t *testing.T) {
	d := newDevice(t)
	if err := d.Destroy(); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); !errors.Is(err, wireguard.ErrClosed) {
		t.Fatalf("Up after Destroy = %v", err)
	}
}

func TestCreateInvalidName(t *testing.T) {
	for _, n := range []string{"", strings.Repeat("a", 16)} {
		if _, err := wireguard.Create(n); !errors.Is(err, wireguard.ErrInvalidConfig) {
			t.Fatalf("Create(%q) = %v", n, err)
		}
	}
}

func TestDestroyRefusesNonWireGuard(t *testing.T) {
	skipIfNotRoot(t)
	it, err := clone.Create("tun")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clone.Destroy(it) })
	if err := wireguard.Destroy(it); !errors.Is(err, wireguard.ErrNotWireGuard) {
		t.Fatalf("Destroy(%s) = %v", it, err)
	}
	if _, err := ifc.Get(it); err != nil {
		t.Fatalf("interface gone: %v", err)
	}
}

// ensurePflog returns the name of a pflog(4) interface. pflog's ioctl handler
// answers unknown ioctls with ENOTTY rather than EINVAL. pflog.ko does not
// follow the if_<driver> module naming that clone.Create autoloads, so the
// test loads it itself (and unloads it again) when needed.
func ensurePflog(t *testing.T) string {
	t.Helper()
	ifaces, err := ifc.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifaces {
		if strings.HasPrefix(i.Name, "pflog") {
			return i.Name
		}
	}
	if name, err := clone.Create("pflog"); err == nil {
		t.Cleanup(func() { _ = clone.Destroy(name) })
		return name
	}
	if out, err := exec.Command("kldload", "pflog").CombinedOutput(); err != nil {
		t.Skipf("pflog(4) not available: kldload pflog: %v: %s", err, out)
	}
	t.Cleanup(func() {
		// Best effort: the module may be busy (e.g. pf in use meanwhile).
		if out, err := exec.Command("kldunload", "pflog").CombinedOutput(); err != nil {
			t.Logf("kldunload pflog: %v: %s", err, out)
		}
	})
	if _, err := ifc.Get("pflog0"); err != nil {
		t.Fatalf("pflog0 missing after kldload pflog: %v", err)
	}
	return "pflog0"
}

func TestNonWireGuardENOTTY(t *testing.T) {
	skipIfNotRoot(t)
	pf := ensurePflog(t)
	names, err := wireguard.List()
	if err != nil {
		t.Fatalf("List with %s present: %v", pf, err)
	}
	if slices.Contains(names, pf) {
		t.Fatalf("List contains %s: %v", pf, names)
	}
	if _, err := wireguard.Open(pf); !errors.Is(err, wireguard.ErrNotWireGuard) {
		t.Fatalf("Open(%s) = %v", pf, err)
	}
	if err := wireguard.Destroy(pf); !errors.Is(err, wireguard.ErrNotWireGuard) {
		t.Fatalf("Destroy(%s) = %v", pf, err)
	}
	if _, err := ifc.Get(pf); err != nil {
		t.Fatalf("%s gone: %v", pf, err)
	}
}

// A Device handle must not destroy a non-WireGuard interface that took over
// its name after the original interface was destroyed elsewhere.
func TestDeviceDestroyRefusesReplacedName(t *testing.T) {
	d := newDevice(t)
	name := d.Name()
	if err := wireguard.Destroy(name); err != nil {
		t.Fatal(err)
	}
	tun, err := clone.Create("tun")
	if err != nil {
		t.Fatal(err)
	}
	if err := ifc.Rename(tun, name); err != nil {
		_ = clone.Destroy(tun)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clone.Destroy(name) })
	if err := d.Destroy(); !errors.Is(err, wireguard.ErrNotWireGuard) {
		t.Fatalf("Device.Destroy on replaced name = %v", err)
	}
	if _, err := ifc.Get(name); err != nil {
		t.Fatalf("tun renamed to %s was destroyed: %v", name, err)
	}
}
