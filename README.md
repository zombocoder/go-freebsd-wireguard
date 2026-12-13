# go-freebsd-wireguard

[![CI](https://github.com/zombocoder/go-freebsd-wireguard/actions/workflows/ci.yml/badge.svg)](https://github.com/zombocoder/go-freebsd-wireguard/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zombocoder/go-freebsd-wireguard.svg)](https://pkg.go.dev/github.com/zombocoder/go-freebsd-wireguard)
[![Go Report Card](https://goreportcard.com/badge/github.com/zombocoder/go-freebsd-wireguard)](https://goreportcard.com/report/github.com/zombocoder/go-freebsd-wireguard)
[![Release](https://img.shields.io/github/v/release/zombocoder/go-freebsd-wireguard?sort=semver)](https://github.com/zombocoder/go-freebsd-wireguard/releases)
[![License: BSD-2-Clause](https://img.shields.io/badge/License-BSD--2--Clause-orange.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.24-00ADD8.svg)](https://golang.org/)
[![FreeBSD](https://img.shields.io/badge/FreeBSD-14.4%2B%20%7C%2015-red.svg)](https://www.freebsd.org/)

Native Go library for managing kernel WireGuard (`if_wg`) interfaces on
FreeBSD, using cgo and base-system `libnv`. No `wg(8)`, `ifconfig(8)` or
`kldload` binaries are involved.

**CI runs on:** FreeBSD 14.5 and 15.1 (amd64), with the native and e2e suites
(including real handshake and traffic between two kernel interfaces) running
as root in QEMU VMs; developed and tested on FreeBSD 15.1. See the
[changelog](CHANGELOG.md).

> **Status:** v0.x until WireGuard inside VNET jails lands.

## Requirements

- FreeBSD 14.4 or later, or 15.x (the `if_wg` headers of 14.1-14.3 lack
  `WGALLOWEDIP_REMOVE_ME`, so the build fails there by design); CI targets
  14.5 and 15.1, development and testing happen on 15.1
- Go 1.24+
- cgo enabled (FreeBSD base C compiler) and `libnv` (in base)
- The `if_wg` kernel module (loaded automatically when an interface is created)
- Root for `Create`, `Destroy`, `Configure`, peer changes and `Secrets`

## Installation

```bash
go get github.com/zombocoder/go-freebsd-wireguard
```

## Quick Start

```go
package main

import (
    "fmt"
    "log"
    "net/netip"
    "time"

    wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func main() {
    priv, err := wireguard.GeneratePrivateKey()
    if err != nil {
        log.Fatal(err)
    }
    peerPub, err := wireguard.ParseKey("<base64 public key of the peer>")
    if err != nil {
        log.Fatal(err)
    }

    dev, err := wireguard.Create("wg0")
    if err != nil {
        log.Fatal(err)
    }
    defer dev.Close()

    port := uint16(51820)
    ep := netip.MustParseAddrPort("203.0.113.7:51820")
    keepalive := 25 * time.Second
    err = dev.Configure(wireguard.Config{
        PrivateKey: &priv,
        ListenPort: &port,
        Peers: []wireguard.PeerConfig{{
            PublicKey:                   peerPub,
            Endpoint:                    &ep,
            PersistentKeepaliveInterval: &keepalive,
            AllowedIPs:                  []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
        }},
    })
    if err != nil {
        log.Fatal(err)
    }
    if err := dev.Up(); err != nil {
        log.Fatal(err)
    }
    fmt.Println("public key:", priv.PublicKey())
}
```

Nil fields in `Config` and `PeerConfig` mean "leave unchanged". Interface
addresses and routes are not part of this package; use
[go-freebsd-ifc](https://github.com/zombocoder/go-freebsd-ifc)
(`ip.Add4`, `route.AddRoute4`), see `examples/site-to-site`.

### Add, update and remove a peer

```go
// AddPeer is an upsert: unknown keys create the peer, known keys update it.
err := dev.AddPeer(wireguard.PeerConfig{
    PublicKey:  peerPub,
    AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")},
})

// Replace the allowed IPs instead of appending, or drop single prefixes.
err = dev.AddPeer(wireguard.PeerConfig{
    PublicKey:         peerPub,
    ReplaceAllowedIPs: true,
    AllowedIPs:        []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24")},
})
err = dev.AddPeer(wireguard.PeerConfig{
    PublicKey:        peerPub,
    RemoveAllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24")},
})

err = dev.RemovePeer(peerPub) // removing an unknown peer is not an error
```

### Inspect

```go
dev, err := wireguard.Open("wg0") // works unprivileged
info, err := dev.Info()
fmt.Println(info.PublicKey, info.ListenPort)
for _, p := range info.Peers {
    fmt.Println(p.PublicKey, p.Endpoint, p.AllowedIPs, p.LastHandshake, p.RxBytes, p.TxBytes)
}

stats, err := dev.Stats() // per-peer handshake time and counters only
names, err := wireguard.List()
```

### Secrets

```go
s, err := dev.Secrets() // root only
if errors.Is(err, wireguard.ErrPermission) {
    // not privileged
}
fmt.Println(s.PrivateKey)                       // PrivateKey(redacted)
reveal := s.PrivateKey.Base64()                 // the base64 key, on purpose
_ = s.PresharedKeys[peerPub].Base64()
```

### Keys and secrets

Public keys (`Key`) print and marshal as base64. Private and preshared keys
have their own types, `PrivateKey` and `PresharedKey`, that never print
themselves:

- `fmt` with any verb (`%v %s %x %d %#v`, inside structs, maps and
  pointers), `String` and `log/slog` show `PrivateKey(redacted)`;
- `MarshalText`, and so `encoding/json` and similar encoders, fail with
  `ErrSecret` instead of writing the key;
- `Base64()` is the one explicit way to get the key as text, and
  `ClientConfig.MarshalText` uses it because writing the client's key is
  that file's purpose.

Parsing (`ParsePrivateKey`, `ParsePresharedKey`, `UnmarshalText`) works as
before, and parse errors never contain the input. `Equal` compares in
constant time.

### Destroy

```go
err := dev.Destroy()        // or wireguard.Destroy("wg0")
```

`Destroy` refuses interfaces that are not WireGuard (`ErrNotWireGuard`).

### Client config file

`ClientConfig` renders a wg-quick style `.conf` for the WireGuard apps
(macOS, iOS, Windows, Android) or `wg-quick(8)`. It only builds text and does
not touch the kernel.

```go
keepalive := 25 * time.Second
conf, err := wireguard.ClientConfig{
    Interface: wireguard.ClientInterface{
        PrivateKey: clientKey,
        Addresses:  []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")},
        DNS:        []netip.Addr{netip.MustParseAddr("1.1.1.1")},
    },
    Peers: []wireguard.ClientPeer{{
        PublicKey:           serverKey.PublicKey(),
        PresharedKey:        &psk,
        AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
        PersistentKeepalive: &keepalive,
        Endpoint:            "vpn.example.com:51820",
    }},
}.MarshalText()
```

Invalid input (zero keys, no peers, duplicate peers or a peer equal to the
interface's own key, an endpoint that is not `host:port`, MTU outside
576..65535, fractional keepalive, a zoned DNS address, anything that would
break a line of the file) returns `ErrInvalidConfig`. The output contains the client's private key.

## API Overview

| Area | Functions |
|---|---|
| Keys | `Key` (public): `ParseKey`, `String`, `IsZero`, text marshalling. `PrivateKey`: `GeneratePrivateKey`, `ParsePrivateKey`, `PublicKey`, `Base64`, `Equal`, `IsZero`. `PresharedKey`: `GeneratePresharedKey`, `ParsePresharedKey`, `Base64`, `Equal`, `IsZero`. Secret types print redacted and refuse `MarshalText` |
| Lifecycle | `Create`, `Open`, `List`, `Destroy`, `Device.Name`, `Device.Close`, `Device.Destroy` |
| Write | `Device.Configure(Config)`, `Device.AddPeer(PeerConfig)`, `Device.RemovePeer(Key)` |
| Read | `Device.Info() DeviceInfo`, `Device.Peers() []Peer`, `Device.Stats() []PeerStats` |
| Secrets | `Device.Secrets() Secrets` |
| Interface | `Device.Up`, `Down`, `SetMTU`, `SetTunnelFIB`, `TunnelFIB` |
| Errors | `ErrNotFound`, `ErrExists`, `ErrNotWireGuard`, `ErrPermission`, `ErrInvalidKey`, `ErrInvalidConfig`, `ErrSecret`, `ErrClosed`, `*OpError` |

A `Device` holds no kernel resources: every operation addresses the interface
by name, so it is safe for concurrent use. `Close` only marks the handle
closed and leaves the interface in place.

`PersistentKeepaliveInterval` is a `*time.Duration` of whole seconds (0..65535s,
0 disables); `Endpoint` is a `*netip.AddrPort`. An IPv4-mapped endpoint
(`[::ffff:192.0.2.1]:51820`) is stored as plain IPv4; an IPv6 zone
(`[fe80::1%em0]:51820`) is kept, so link-local endpoints work.

## Error Handling

```go
dev, err := wireguard.Create("wg0")
if errors.Is(err, wireguard.ErrExists) { /* already there */ }
if errors.Is(err, wireguard.ErrPermission) { /* need root */ }
if errors.Is(err, syscall.EPERM) { /* also works */ }

err = dev.SetMTU(100000)
if errors.Is(err, syscall.EINVAL) { /* kernel errno is preserved */ }

var opErr *wireguard.OpError
if errors.As(err, &opErr) {
    fmt.Println(opErr.Op, opErr.Iface, opErr.Err)
}
```

## Privileges

| Operation | Needs root |
|---|---|
| `Info`, `Peers`, `Stats`, `List`, `Open` | no; results never contain secrets |
| `Secrets` | yes; otherwise `ErrPermission` |
| `Create`, `Destroy`, `Configure`, `AddPeer`, `RemovePeer`, `Up`, `Down`, `SetMTU`, `SetTunnelFIB` | yes |

Private and preshared keys are only returned by `Secrets`, as `PrivateKey`
and `PresharedKey` values that print redacted.

## Examples

| Example | What it does |
|---|---|
| `examples/create` | Create `wg0`, generate a key, set the port, bring it up, print the public key |
| `examples/peer` | Add/update/remove a peer (`-iface -pubkey -allowed -endpoint -keepalive -remove`) |
| `examples/inspect` | Print a device like `wg show` (`-secrets` for keys, root only) |
| `examples/site-to-site` | Interface, peer, tunnel address and route to the remote subnet |
| `examples/server` | Road-warrior test server: creates `wg0`, server and client keys, `10.8.0.1/24`, adds the client and prints a client `.conf` to import (`-out client.conf`, `-allowed` with comma-separated prefixes, `-endpoint`, `-dns`, `-keep`); destroys the interface on Ctrl-C. It does not touch forwarding or the firewall: for a full tunnel it prints the `sysctl`/pf commands to enable NAT yourself |

`make examples` builds them into `bin/`.

## Not Yet: VNET Jails

v1 manages WireGuard interfaces in the host network stack. Operating on
interfaces inside VNET jails (`OpenInJail`) is planned. Note that an `if_wg`
interface moved into a VNET keeps its UDP socket in the vnet it was created
in. The traffic e2e test relies on this.

## FreeBSD Only

The library targets FreeBSD only and has no stubs for other systems.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md) and report security issues privately as
described in [SECURITY.md](SECURITY.md). A feature list is in
[FEATURES.md](FEATURES.md).

## Related Projects

- [go-freebsd-ifc](https://github.com/zombocoder/go-freebsd-ifc) - interface control (create/destroy, addresses, routes)
- [go-freebsd-jail](https://github.com/zombocoder/go-freebsd-jail) - jail management

## License

BSD-2-Clause
