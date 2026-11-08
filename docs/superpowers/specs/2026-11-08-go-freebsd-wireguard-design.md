# go-freebsd-wireguard — Design

Date: 2026-11-08
Module: `github.com/zombocoder/go-freebsd-wireguard`

## 1. Intent

A native Go library for managing kernel WireGuard (`if_wg`) on FreeBSD, in the
same style as `go-freebsd-jail` and `go-freebsd-ifc`: cgo + base-system C
libraries, a narrow C bridge, no shelling out. It is the WireGuard building
block for a future VPN control plane, mesh networking between FreeBSD nodes,
and networking between VNET jails.

Why native: no dependency on `wg(8)`/`ifconfig(8)` being installed or on their
output formats; typed errors; atomic kernel operations; usable from long-running
Go daemons.

## 2. Goals / Non-goals / Anti-goals

**Goals (v1, host only)**
- Create / Open / List / Destroy `wg` interfaces.
- Configure private key, listen port, user cookie (`SO_USER_COOKIE` for ipfw/pf matching), peers.
- Tunnel FIB of the UDP socket (`SIOCSTUNFIB`/`SIOCGTUNFIB`, = `ifconfig wg0 tunnelfib N`). (Claude's call: wg-specific, so it lives here, not in ifc.)
- Add / update / remove peers with incremental `SIOCSWG` calls (no
  read-modify-write of the whole config).
- Peer fields: public key, preshared key, endpoint (v4/v6), allowed IPs (v4/v6,
  add/replace/remove individual), persistent keepalive.
- Read state via `SIOCGWG`: device public key, port, peers, last handshake,
  rx/tx bytes.
- Key generation, public-key derivation, base64 parse/format (wg-compatible).
- `Up`/`Down`/`SetMTU` and interface addresses via `go-freebsd-ifc`.
- Real-traffic e2e tests on FreeBSD (handshake + ping between two `wg`
  interfaces).

**Non-goals (v1)**
- WireGuard inside VNET jails (planned next — see §9; design must not block it).
- Parsing `wg-quick`-style config files. (Rendering a client config was added
  later at the user's request: `ClientConfig.MarshalText`.)
- Daemon, CLI, control plane.

**Anti-goals (failure even if it "works")**
- Calling `wg`, `ifconfig`, `kldload` binaries, or any CLI fallback.
- Returning private/preshared keys in monitoring/read structures by default.
- `AddPeer`/`RemovePeer` implemented as get-whole-config → modify → set-whole-config
  (races with other writers, resets state).
- Duplicating `go-freebsd-ifc` functionality (addresses, routes, MTU, flags).
- `jail_attach()`/`setfib` from arbitrary goroutines.

## 3. Constraints

- FreeBSD 14.x and 15.x, amd64 (arm64 nice-to-have). Development VM:
  `ssh 192.168.88.50`, FreeBSD 15.1, Go 1.26, privilege via `doas`.
- Go ≥ 1.24, cgo required. FreeBSD only, no stubs for other systems (changed
  at the user's request; originally every GOOS returned `ErrNotSupported`).
- Links against base `libnv` (`-lnv`), headers `<sys/nv.h>`, `<dev/wg/if_wg.h>`.
- Depends on `github.com/zombocoder/go-freebsd-ifc` (v1.1.0+) for interface
  flags, MTU, addresses, routes. (Decided by user.)
- **§3a — cross-repo change (decided by user):** export clone create/destroy
  from go-freebsd-ifc as a new public package `clone` (`clone.Create(name)
  (string, error)`, `clone.Destroy(name) error`, thin wrappers over
  `internal/cloneops`, with tests and CHANGELOG entry), released as ifc v1.2.0.
  wireguard requires ifc ≥ v1.2.0; during development use a `replace` to
  `../go-freebsd-ifc` (or a go.work) and on the VM sync both repos. Tagging
  and pushing ifc is the user's job.
- No git commits in either repo — the user commits (user instruction).
- License BSD-2-Clause; repo layout/tooling (Makefile targets, CI, README badges,
  CHANGELOG, CONTRIBUTING, SECURITY) mirrors go-freebsd-jail.

## 4. Kernel interface (verified against FreeBSD 15.1 `sys/dev/wg/if_wg.c`)

- `SIOCSWG` / `SIOCGWG` = `_IOWR('i', 210/211, struct wg_data_io)` on any
  `AF_INET` (or `AF_LOCAL`) datagram socket; `wgd_name` = ifname,
  `wgd_data`/`wgd_size` = packed nvlist.
- `SIOCGWG` size protocol: call with `wgd_size = 0` to get required size, then
  allocate and call again; retry on `ENOSPC` (config may grow between calls).
- Device nvlist keys: `listen-port` (number), `user-cookie` (number ≤ UINT32),
  `public-key`, `private-key` (binary 32; private only if `PRIV_NET_WG`),
  `replace-peers` (bool, set only), `peers` (nvlist array).
- Peer nvlist keys: `public-key` (required), `remove` (bool), `replace-allowedips`
  (bool), `preshared-key` (binary 32), `endpoint` (binary `sockaddr_in` /
  `sockaddr_in6`), `persistent-keepalive-interval` (number, seconds),
  `allowed-ips` (nvlist array), read-only: `last-handshake-time` (binary
  `struct timespec`-like 64-bit sec+nsec), `rx-bytes`, `tx-bytes`.
- Allowed-IP nvlist keys: `cidr` (number), `ipv4` / `ipv6` (binary
  in_addr/in6_addr), `flags` (number, `WGALLOWEDIP_REMOVE_ME` = 0x1).
- Kernel semantics to expose faithfully: a peer entry for an unknown key
  *creates* it, for a known key *updates* it (upsert); allowed IPs are appended
  unless `replace-allowedips`; a peer whose key equals the device's own public
  key is silently ignored; setting a private key removes a peer with the
  matching public key.
- Interface create/destroy: delegated to go-freebsd-ifc (see §3a). ifc's
  existing `internal/cloneops` already does `SIOCIFCREATE` on an `ifreq` named
  e.g. `wg0` (exact unit honoured), retries once after `kldload(2)` of
  `if_<driver>` on EINVAL, and `SIOCIFDESTROY`.

## 5. Public API (package `wireguard`, root of module)

```go
// Keys
type Key [32]byte
func GeneratePrivateKey() (Key, error)      // crypto/rand + clamping
func GeneratePresharedKey() (Key, error)
func ParseKey(b64 string) (Key, error)
func (k Key) PublicKey() Key                 // golang.org/x/crypto/curve25519
func (k Key) String() string                 // base64, wg-compatible
func (k Key) IsZero() bool
// Key implements encoding.TextMarshaler/TextUnmarshaler.

// Lifecycle
func Create(name string) (*Device, error)    // "wg0"; error ErrExists if present
func Open(name string) (*Device, error)      // ErrNotFound / ErrNotWireGuard
func List() ([]string, error)                // names of wg interfaces
func Destroy(name string) error
func (d *Device) Name() string
func (d *Device) Close() error               // releases handle only
func (d *Device) Destroy() error             // destroys kernel interface

// Write
type Config struct {
    PrivateKey   *Key
    ListenPort   *uint16       // 0 = random port
    UserCookie   *uint32
    ReplacePeers bool
    Peers        []PeerConfig
}
type PeerConfig struct {
    PublicKey                   Key
    Remove                      bool
    PresharedKey                *Key        // pointer to zero Key clears it
    Endpoint                    *netip.AddrPort
    PersistentKeepaliveInterval *time.Duration // whole seconds, 0 disables
    ReplaceAllowedIPs           bool
    AllowedIPs                  []netip.Prefix
    RemoveAllowedIPs            []netip.Prefix   // WGALLOWEDIP_REMOVE_ME
}
func (d *Device) Configure(cfg Config) error   // one SIOCSWG
func (d *Device) AddPeer(p PeerConfig) error   // upsert; one SIOCSWG
func (d *Device) RemovePeer(pub Key) error     // one SIOCSWG
// nil pointer fields = "leave unchanged" (not sent).

// Read
type Device struct { /* unexported: name, socket fd */ }
type DeviceInfo struct {
    Name       string
    PublicKey  Key
    ListenPort uint16
    UserCookie uint32
    Peers      []Peer
}
type Peer struct {
    PublicKey                   Key
    Endpoint                    netip.AddrPort  // zero if unset
    AllowedIPs                  []netip.Prefix
    PersistentKeepaliveInterval time.Duration
    LastHandshake               time.Time       // zero if never
    RxBytes, TxBytes            uint64
}
// No HasPresharedKey: unprivileged callers cannot know it, and computing it
// would pull PSKs into the monitoring path. (Claude's call.)
func (d *Device) Info() (DeviceInfo, error)
func (d *Device) Peers() ([]Peer, error)
func (d *Device) Stats() ([]PeerStats, error)  // key, handshake, rx, tx only

// Secrets — separate, explicit
type Secrets struct { PrivateKey Key; PresharedKeys map[Key]Key }
func (d *Device) Secrets() (Secrets, error)    // requires privilege
// ErrPermission when the kernel returns public-key but omits private-key
// (kernel exports private-key iff caller has PRIV_NET_WG and a key is set).

func (d *Device) SetTunnelFIB(fib int) error
func (d *Device) TunnelFIB() (int, error)

// Interface ops (thin wrappers over go-freebsd-ifc)
func (d *Device) Up() error
func (d *Device) Down() error
func (d *Device) SetMTU(mtu int) error
```

The spec's sketch types `Device{Name, PublicKey, ListenPort, Peers}` became
`DeviceInfo` because `Device` is the handle; `Endpoint *net.UDPAddr` became
`netip.AddrPort` to match `netip.Prefix` usage.

Errors (`errors.go`): sentinel `ErrNotFound`, `ErrExists`,
`ErrNotWireGuard`, `ErrPermission`, `ErrInvalidKey`, `ErrClosed`, plus
`*OpError{Op, Iface, Err}` wrapping `syscall.Errno` so `errors.Is(err,
syscall.EPERM)` and `errors.Is(err, ErrPermission)` both work.

## 6. Internal layout

```
wireguard_freebsd.go device.go peer.go config.go convert.go key.go errors.go
clientconfig.go                 // wg-quick client .conf rendering (added later)
internal/native/                // freebsd only, cgo
  bridge.h bridge.c             // nvlist pack/unpack, ioctl calls, sockaddr conv
  ioctl_freebsd.go              // create/destroy/SIOCSWG/SIOCGWG wrappers
  nvlist_freebsd.go             // Go <-> C struct marshalling
  device_freebsd.go
examples/{create,peer,inspect,site-to-site,server}/
tests/unit/                     // pure Go: keys, config validation, encoding
tests/e2e/                      // -tags=e2e, root on FreeBSD
```

C bridge stays narrow: Go passes flat C structs (device config + arrays of
peer / allowed-ip structs) to C, C builds the nvlist, packs it, calls ioctl,
frees. For reads C unpacks into a C-allocated flat structure that Go copies and
frees. No nvlist pointers escape into Go. Secrets in C buffers are
`explicit_bzero`'d before free; Go-side `Key` copies are the caller's concern.

API stability: releases are v0.x until the VNET phase lands. `*Device` stays a
concrete struct but holds an unexported backend interface (v1: local ioctls),
so the jail phase can add `OpenInJail(jid, name)` returning the same `*Device`
without breaking callers. (Claude's call.)

Thread-safety: `Device` methods are safe for concurrent use (each op is one
ioctl on a shared fd, or the handle opens a socket per call — builder's call).

## 7. Testing

- Unit tests (any OS): key gen/derive vs known vectors from wireguard-tools,
  base64 round trip, config validation, nvlist marshalling logic that is pure Go.
- E2E (`-tags=e2e`, FreeBSD, root via `doas` on 192.168.88.50):
  lifecycle (create/open/list/destroy, duplicate, not-found); configure + read
  back; add/update/remove peer; allowed-IP append/replace/remove; privilege
  (non-root Info hides private key, Secrets fails); **real traffic**: two `wg`
  interfaces on the same host, endpoints on 127.0.0.1 different ports,
  addresses via `go-freebsd-ifc`, each in its own FIB or (preferred if it is
  simpler) one side in a throwaway VNET jail created with `go-freebsd-jail`
  — verify handshake time set and rx/tx counters grow after ping.
  Builder chooses the topology that actually works; document it.
- The no-CLI rule applies to library code only. E2E tests may run `ping`,
  `jexec`, `ifconfig` to *observe/drive traffic* (decided by user); all
  WireGuard configuration in tests must go through this library.
- Tests clean up all interfaces they create, even on failure.
- CI: GitHub Actions like go-freebsd-jail (lint + non-FreeBSD build, QEMU
  FreeBSD 14.x and 15.x running e2e as root).

## 8. Decisions left to the builder (marked as Claude's calls)

- `List` implementation: enumerate interfaces (getifaddrs / go-freebsd-ifc
  `List`) and keep those that answer `SIOCGWG` (or whose driver is `wg`).
- Whether `Device` holds one fd or opens per call.
- Exact field naming beyond what's in §5; doc comments; example contents.
- Go ≥ 1.24 in go.mod.

## 9. Forward compatibility: VNET jails (next phase)

Native ops must be plain functions of (ifname, payload) with no hidden global
state, so the next phase can run them in a jail's network context by executing
a helper in a separate process (the `go-freebsd-jail/exec` model), never by
`jail_attach()` from a goroutine. Likely shape: `wireguard.InJail(jid)` returns
an executor implementing the same Device API. Moving a `wg` interface into a
VNET (`go-freebsd-ifc` `MoveToVNET`) keeps its UDP socket in the creating vnet
— a property worth documenting then.
