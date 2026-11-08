package unit

import (
	"errors"
	"fmt"
	"syscall"
	"testing"

	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func TestOpErrorIs(t *testing.T) {
	e := &wireguard.OpError{Op: "set", Iface: "wg0", Err: syscall.EPERM}
	if !errors.Is(e, wireguard.ErrPermission) || !errors.Is(e, syscall.EPERM) || errors.Is(e, wireguard.ErrNotFound) {
		t.Fatal("EPERM mapping wrong")
	}
	if got, want := e.Error(), "wireguard: set wg0: operation not permitted"; got != want {
		t.Fatalf("message = %q, want %q", got, want)
	}
	cases := []struct {
		err    syscall.Errno
		target error
	}{
		{syscall.EACCES, wireguard.ErrPermission},
		{syscall.ENXIO, wireguard.ErrNotFound},
		{syscall.ENOENT, wireguard.ErrNotFound},
		{syscall.EEXIST, wireguard.ErrExists},
	}
	for _, c := range cases {
		if !errors.Is(&wireguard.OpError{Op: "x", Iface: "wg0", Err: c.err}, c.target) {
			t.Errorf("%v should match %v", c.err, c.target)
		}
	}
}

func TestOpErrorNilErr(t *testing.T) {
	e := &wireguard.OpError{Op: "open", Iface: "wg0"}
	if got, want := e.Error(), "wireguard: open wg0: unknown error"; got != want {
		t.Fatalf("message = %q, want %q", got, want)
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap of nil Err must be nil")
	}
	for _, target := range []error{wireguard.ErrNotFound, wireguard.ErrPermission, wireguard.ErrExists, syscall.EINVAL} {
		if errors.Is(e, target) {
			t.Errorf("nil Err matched %v", target)
		}
	}
}

func TestOpErrorNoIface(t *testing.T) {
	e := &wireguard.OpError{Op: "list", Err: syscall.EPERM}
	if got, want := e.Error(), "wireguard: list: operation not permitted"; got != want {
		t.Fatalf("message = %q, want %q", got, want)
	}
}

func TestErrClosedMessage(t *testing.T) {
	if got := wireguard.ErrClosed.Error(); got != "wireguard: device handle closed" {
		t.Fatalf("ErrClosed = %q", got)
	}
}

func TestOpErrorIsWrappedErrno(t *testing.T) {
	e := &wireguard.OpError{Op: "set", Iface: "wg0", Err: fmt.Errorf("x: %w", syscall.EPERM)}
	if !errors.Is(e, wireguard.ErrPermission) {
		t.Fatal("wrapped EPERM does not match ErrPermission")
	}
	if !errors.Is(e, syscall.EPERM) || errors.Is(e, wireguard.ErrNotFound) {
		t.Fatal("wrapped EPERM mapping wrong")
	}
	n := &wireguard.OpError{Op: "open", Iface: "wg0", Err: fmt.Errorf("y: %w", syscall.ENXIO)}
	if !errors.Is(n, wireguard.ErrNotFound) {
		t.Fatal("wrapped ENXIO does not match ErrNotFound")
	}
}
