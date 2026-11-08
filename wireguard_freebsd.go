//go:build freebsd

package wireguard

import (
	"errors"
	"regexp"
	"sort"
	"syscall"

	"github.com/zombocoder/go-freebsd-ifc/clone"
	ifc "github.com/zombocoder/go-freebsd-ifc/if"
	"github.com/zombocoder/go-freebsd-wireguard/internal/native"
)

const ifNameSize = 16 // IFNAMSIZ

var wgNameRE = regexp.MustCompile(`^wg[0-9]+$`)

// localBackend drives the host's kernel through ifc and the native ioctls.
type localBackend struct{}

// toErrno converts ifc/clone errors to bare syscall.Errno values so that
// OpError classification and errors.Is(err, syscall.EXXX) work; ifc maps
// errnos onto its own sentinels, which are mapped back here. Unknown errors
// pass through unchanged.
func toErrno(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ifc.ErrNotFound):
		return syscall.ENXIO
	case errors.Is(err, ifc.ErrPermission):
		return syscall.EPERM
	case errors.Is(err, ifc.ErrExists):
		return syscall.EEXIST
	case errors.Is(err, ifc.ErrInvalidArgument):
		return syscall.EINVAL
	case errors.Is(err, ifc.ErrBusy):
		return syscall.EBUSY
	case errors.Is(err, ifc.ErrNotSupported):
		return syscall.EOPNOTSUPP
	case errors.Is(err, ifc.ErrNetworkDown):
		return syscall.ENETDOWN
	case errors.Is(err, ifc.ErrAddressInUse):
		return syscall.EADDRINUSE
	case errors.Is(err, ifc.ErrAddressNotAvailable):
		return syscall.EADDRNOTAVAIL
	}
	var en syscall.Errno
	if errors.As(err, &en) {
		return en
	}
	return err
}

// notWireGuard reports whether a SIOCGWG failure means the interface exists
// but is not wg(4). Drivers answer the unknown ioctl differently: most with
// EINVAL, pflog(4)/pfsync(4) with ENOTTY, some with EOPNOTSUPP.
func notWireGuard(err error) bool {
	return err == syscall.EINVAL || err == syscall.ENOTTY || err == syscall.EOPNOTSUPP
}

// probe checks that name is a wg(4) interface without reading its
// configuration (no key material is copied). A non-wg(4) interface yields
// ErrNotWireGuard; other failures are bare errnos.
func probe(name string) error {
	err := native.Probe(name)
	if err != nil && notWireGuard(err) {
		return ErrNotWireGuard
	}
	return err
}

func (localBackend) set(name string, d *native.DeviceData) error { return native.Set(name, d) }
func (localBackend) get(name string, withSecrets bool) (*native.DeviceData, error) {
	return native.Get(name, withSecrets)
}
func (localBackend) setUp(name string, up bool) error  { return toErrno(ifc.SetUp(name, up)) }
func (localBackend) setMTU(name string, mtu int) error { return toErrno(ifc.SetMTU(name, mtu)) }

// destroy refuses to remove an interface that is not (or no longer) wg(4),
// e.g. one that took over the name of a wg interface destroyed elsewhere.
func (localBackend) destroy(name string) error {
	if err := probe(name); err != nil {
		return err
	}
	return toErrno(clone.Destroy(name))
}

func (localBackend) setTunnelFIB(name string, fib int) error {
	return native.SetTunnelFIB(name, fib)
}
func (localBackend) tunnelFIB(name string) (int, error) { return native.TunnelFIB(name) }

// Create creates a WireGuard interface. A name of the form wgN is created
// directly; any other name is created as a wg clone and renamed.
//
// The check that name is free and the creation are separate kernel calls: if
// another process creates the same name in between, the kernel's EEXIST is
// returned, which also matches ErrExists.
func Create(name string) (*Device, error) {
	if name == "" || len(name) >= ifNameSize {
		return nil, &OpError{Op: "create", Iface: name, Err: ErrInvalidConfig}
	}
	fail := func(err error) (*Device, error) {
		return nil, &OpError{Op: "create", Iface: name, Err: toErrno(err)}
	}
	if _, err := ifc.Get(name); err == nil {
		return nil, &OpError{Op: "create", Iface: name, Err: ErrExists}
	} else if !errors.Is(err, ifc.ErrNotFound) {
		return fail(err)
	}
	if wgNameRE.MatchString(name) {
		if _, err := clone.Create(name); err != nil {
			return fail(err)
		}
	} else {
		tmp, err := clone.Create("wg")
		if err != nil {
			return fail(err)
		}
		if err := ifc.Rename(tmp, name); err != nil {
			_ = clone.Destroy(tmp)
			return fail(err)
		}
	}
	return &Device{name: name, b: localBackend{}}, nil
}

// Open returns a handle to an existing WireGuard interface.
func Open(name string) (*Device, error) {
	if _, err := ifc.Get(name); err != nil {
		return nil, &OpError{Op: "open", Iface: name, Err: toErrno(err)}
	}
	if err := probe(name); err != nil {
		return nil, &OpError{Op: "open", Iface: name, Err: err}
	}
	return &Device{name: name, b: localBackend{}}, nil
}

// List returns the names of all WireGuard interfaces, sorted.
func List() ([]string, error) {
	ifaces, err := ifc.List()
	if err != nil {
		return nil, &OpError{Op: "list", Err: toErrno(err)}
	}
	var names []string
	for _, i := range ifaces {
		switch err := probe(i.Name); err {
		case nil:
			names = append(names, i.Name)
		case ErrNotWireGuard, syscall.ENXIO: // not WireGuard, or vanished meanwhile
		default:
			return nil, &OpError{Op: "list", Iface: i.Name, Err: err}
		}
	}
	sort.Strings(names)
	return names, nil
}

// Destroy removes the named WireGuard interface. An interface that is not
// wg(4) is left alone and ErrNotWireGuard is returned.
//
// The WireGuard check and the destroy are two kernel calls (the kernel has no
// "destroy only if wg(4)"): an interface destroyed and replaced under the
// same name by another process between the two calls is not detected.
func Destroy(name string) error {
	if err := (localBackend{}).destroy(name); err != nil {
		return &OpError{Op: "destroy", Iface: name, Err: err}
	}
	return nil
}
