//go:build e2e && freebsd

// Real traffic between two kernel wg interfaces configured entirely through
// this library.
//
// Topology (verified on FreeBSD 15.1):
//
//	host vnet                               jail vnet (throwaway, Path "/")
//	  wgA 10.99.0.1/24                        wgB 10.99.0.2/24
//	  UDP 127.0.0.1:portA  <-- lo0 -->  UDP 127.0.0.1:portB (socket stays in host vnet)
//
// portA and portB are free UDP ports picked at run time.
//
// Both interfaces are created and fully configured (keys, listen ports, peers,
// endpoints, allowed IPs) on the host. Side B is then moved into a VNET jail
// with ifc.MoveToVNET. if_wg creates its UDP socket with the credential of
// the creating process, so B's socket stays in the host vnet: both endpoints
// meet on host loopback while the tunnel addresses live in different network
// stacks, which forces ping traffic through the tunnel. The jail-side tunnel
// address is set with jexec ifconfig; nothing WireGuard-specific is
// configured outside this library.
package e2e

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	ifc "github.com/zombocoder/go-freebsd-ifc/if"
	"github.com/zombocoder/go-freebsd-ifc/ip"
	jailexec "github.com/zombocoder/go-freebsd-jail/exec"
	"github.com/zombocoder/go-freebsd-jail/jail"
	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func TestHandshakeAndTraffic(t *testing.T) {
	a := newDevice(t)
	b := newDevice(t)
	privA, privB := mustKey(t), mustKey(t)
	lo := netip.MustParseAddr("127.0.0.1")
	epA := netip.AddrPortFrom(lo, freeUDPPort(t))
	epB := netip.AddrPortFrom(lo, freeUDPPort(t))
	for i := 0; epA == epB && i < 10; i++ {
		epB = netip.AddrPortFrom(lo, freeUDPPort(t))
	}
	if epA == epB {
		t.Fatalf("got the same free port repeatedly: %v", epA)
	}

	if err := a.Configure(wireguard.Config{
		PrivateKey: &privA,
		ListenPort: ptr(epA.Port()),
		Peers: []wireguard.PeerConfig{{
			PublicKey:  privB.PublicKey(),
			Endpoint:   &epB,
			AllowedIPs: prefixes(t, "10.99.0.2/32"),
		}},
	}); err != nil {
		t.Fatalf("configure A: %v", err)
	}
	if err := b.Configure(wireguard.Config{
		PrivateKey: &privB,
		ListenPort: ptr(epB.Port()),
		Peers: []wireguard.PeerConfig{{
			PublicKey:  privA.PublicKey(),
			Endpoint:   &epA,
			AllowedIPs: prefixes(t, "10.99.0.1/32"),
		}},
	}); err != nil {
		t.Fatalf("configure B: %v", err)
	}

	jailName := fmt.Sprintf("wgtraffic%d", os.Getpid())
	jid, err := jail.Create(jail.Config{Name: jailName, Path: "/", Persist: true, VNET: true})
	if err != nil {
		t.Fatalf("jail.Create: %v", err)
	}
	t.Cleanup(func() {
		if err := jail.Remove(jailName); err != nil {
			t.Logf("cleanup: jail.Remove(%s): %v", jailName, err)
		}
	})

	if err := ifc.MoveToVNET(b.Name(), int(jid)); err != nil {
		t.Fatalf("MoveToVNET(%s): %v", b.Name(), err)
	}
	// Runs before jail.Remove and the Destroy cleanups (LIFO), so B is back
	// on the host when newDevice's cleanup destroys it.
	t.Cleanup(func() {
		if err := ifc.ReclaimFromVNET(b.Name(), int(jid)); err != nil {
			t.Logf("cleanup: ReclaimFromVNET(%s): %v", b.Name(), err)
		}
	})

	if out, err := jailexec.Output(jailName, "/sbin/ifconfig", b.Name(), "inet", "10.99.0.2/24", "up"); err != nil {
		t.Fatalf("jail ifconfig %s: %v\n%s", b.Name(), err, out)
	}
	if err := ip.Add4(a.Name(), net.IPv4(10, 99, 0, 1), net.CIDRMask(24, 32)); err != nil {
		t.Fatalf("ip.Add4(%s): %v", a.Name(), err)
	}
	if err := a.Up(); err != nil {
		t.Fatalf("Up(%s): %v", a.Name(), err)
	}

	ping := func() {
		t.Helper()
		out, err := exec.Command("ping", "-c", "3", "-t", "10", "10.99.0.2").CombinedOutput()
		if err != nil {
			t.Fatalf("ping 10.99.0.2: %v\n%s", err, out)
		}
	}

	ping()
	stats, err := a.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 {
		t.Fatalf("Stats = %+v, want 1 peer", stats)
	}
	s := stats[0]
	// Tolerate the handshake time being up to 2s in the future (clock skew
	// between the kernel's timestamp and time.Now).
	if age := time.Since(s.LastHandshake); s.LastHandshake.IsZero() || age < -2*time.Second || age > 30*time.Second {
		t.Errorf("LastHandshake = %v (age %v), want within -2s..30s of now", s.LastHandshake, age)
	}
	if s.RxBytes == 0 || s.TxBytes == 0 {
		t.Errorf("RxBytes = %d, TxBytes = %d, want both > 0", s.RxBytes, s.TxBytes)
	}

	peers, err := a.Peers()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].Endpoint != epB {
		t.Fatalf("Peers = %+v, want one peer with endpoint %v", peers, epB)
	}

	ping()
	stats, err = a.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].RxBytes <= s.RxBytes {
		t.Fatalf("RxBytes after second ping = %+v, want > %d", stats, s.RxBytes)
	}
}
