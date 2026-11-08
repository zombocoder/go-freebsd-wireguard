# Features

## Interface Lifecycle
- Create, open, list and destroy `wg` interfaces (`Create`, `Open`, `List`, `Destroy`)
- `Destroy` refuses interfaces that are not WireGuard (`ErrNotWireGuard`)
- Bring the interface up/down, set the MTU and the tunnel FIB

## Configuration
- Private key, listen port and `SO_USER_COOKIE` (for ipfw/pf matching)
- Add, update and remove peers with a single kernel call each (no
  read-modify-write of the whole configuration)
- Peer endpoint (IPv4/IPv6, including link-local with zone), preshared key,
  persistent keepalive
- Allowed IPs: add, replace the set, or remove individual prefixes
- Input validated before any system call

## Monitoring
- `Info`, `Peers` and `Stats`: public key, port, endpoints, allowed IPs,
  last handshake, rx/tx bytes; unprivileged and never contain secrets
- `Secrets` returns private and preshared keys in a separate, explicit call
  (root only, otherwise `ErrPermission`)

## Keys
- wg-compatible private/preshared key generation, public-key derivation
  (Curve25519), base64 parsing and formatting, text marshalling

## Native C/cgo Bindings
- Direct `SIOCSWG`/`SIOCGWG` ioctls with `libnv`; no `wg`, `ifconfig` or
  `kldload` binaries
- Key material in C buffers is wiped before free
- Interface create/destroy, addresses and routes via
  [go-freebsd-ifc](https://github.com/zombocoder/go-freebsd-ifc)

## Platform
- FreeBSD only (14.4+ and 15.x); there are no stubs for other systems

## Error Handling
- Typed sentinel errors (`ErrNotFound`, `ErrExists`, `ErrPermission`, ...)
- `*OpError` wraps `syscall.Errno`; `errors.Is` works with both the sentinels
  and `syscall.EPERM`, `syscall.EINVAL` etc., also for operations that go
  through go-freebsd-ifc (`Up`, `Down`, `SetMTU`, `Create`, `Destroy`)
