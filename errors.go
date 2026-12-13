package wireguard

import (
	"errors"
	"syscall"
)

// Sentinel errors. Test for them with errors.Is; an *OpError also matches
// ErrNotFound, ErrExists and ErrPermission when it wraps the corresponding
// errno.
var (
	// ErrNotFound means the interface does not exist (ENXIO, ENOENT).
	ErrNotFound = errors.New("wireguard: interface or peer not found")
	// ErrExists means an interface with the requested name already exists
	// (EEXIST).
	ErrExists = errors.New("wireguard: already exists")
	// ErrNotWireGuard means the interface exists but is not a wg(4)
	// interface; Open, List and Destroy leave such interfaces alone.
	ErrNotWireGuard = errors.New("wireguard: not a wireguard interface")
	// ErrPermission means the caller lacks the privilege for the operation
	// (EPERM, EACCES), including reading secrets without root.
	ErrPermission = errors.New("wireguard: permission denied")
	// ErrInvalidKey means a key could not be parsed: bad base64 or not
	// KeySize bytes.
	ErrInvalidKey = errors.New("wireguard: invalid key")
	// ErrInvalidConfig means a configuration or argument was rejected by the
	// library before reaching the kernel.
	ErrInvalidConfig = errors.New("wireguard: invalid configuration")
	// ErrSecret means a private or preshared key was asked to encode
	// itself implicitly (MarshalText); call Base64 to do it on purpose.
	ErrSecret = errors.New("wireguard: secret key not marshaled implicitly")
	// ErrClosed means the Device handle was closed or destroyed.
	ErrClosed = errors.New("wireguard: device handle closed")
)

// OpError describes a failed operation on an interface.
type OpError struct {
	Op    string
	Iface string
	Err   error
}

func (e *OpError) Error() string {
	s := "wireguard: " + e.Op
	if e.Iface != "" {
		s += " " + e.Iface
	}
	if e.Err == nil {
		return s + ": unknown error"
	}
	return s + ": " + e.Err.Error()
}

func (e *OpError) Unwrap() error { return e.Err }

// Is maps common errno values onto the package sentinel errors. The errno may
// itself be wrapped inside Err.
func (e *OpError) Is(target error) bool {
	var en syscall.Errno
	if !errors.As(e.Err, &en) {
		return false
	}
	switch target {
	case ErrPermission:
		return en == syscall.EPERM || en == syscall.EACCES
	case ErrNotFound:
		return en == syscall.ENXIO || en == syscall.ENOENT
	case ErrExists:
		return en == syscall.EEXIST
	}
	return false
}
