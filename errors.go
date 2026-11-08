package wireguard

import (
	"errors"
	"syscall"
)

var (
	ErrNotFound      = errors.New("wireguard: interface or peer not found")
	ErrExists        = errors.New("wireguard: already exists")
	ErrNotWireGuard  = errors.New("wireguard: not a wireguard interface")
	ErrPermission    = errors.New("wireguard: permission denied")
	ErrInvalidKey    = errors.New("wireguard: invalid key")
	ErrInvalidConfig = errors.New("wireguard: invalid configuration")
	ErrClosed        = errors.New("wireguard: device handle closed")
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

// Is maps common errno values onto the package sentinel errors.
func (e *OpError) Is(target error) bool {
	en, ok := e.Err.(syscall.Errno)
	if !ok {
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
