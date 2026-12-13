# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/). Releases are v0.x until
WireGuard inside VNET jails lands.

## [Unreleased]

## [0.2.0] - 2026-12-13

### Security

- Private and preshared keys printed themselves: they shared the `Key` type
  with public keys, so `fmt`, logs and `encoding/json` wrote them in
  base64 (`fmt.Println(secrets)` showed the private key). They now have
  their own types, `PrivateKey` and `PresharedKey`, which print
  `PrivateKey(redacted)` with every `fmt` verb and in `log/slog`, and whose
  `MarshalText` fails with the new `ErrSecret`. `Base64()` returns the key
  on purpose.

### Changed (breaking)

- `GeneratePrivateKey` returns `PrivateKey`, `GeneratePresharedKey`
  returns `PresharedKey`; new `ParsePrivateKey` and `ParsePresharedKey`.
  `Key` is the public key type only: `Key.PublicKey` moved to
  `PrivateKey.PublicKey`.
- `Config.PrivateKey` is `*PrivateKey`, `PeerConfig.PresharedKey` and
  `ClientPeer.PresharedKey` are `*PresharedKey`,
  `ClientInterface.PrivateKey` is `PrivateKey`, `Secrets` holds
  `PrivateKey` and `map[Key]PresharedKey`.
- `examples/site-to-site` reads the private key from `-key-file` (a file,
  or `-` for stdin) instead of `-key`, which put it on the command line;
  `examples/inspect -secrets` reveals keys with `Base64`.

Migration: replace `wireguard.Key` with `wireguard.PrivateKey` or
`wireguard.PresharedKey` where it holds a secret, `ParseKey` with the
matching parser for secrets, and `fmt.Sprint(secret)` with
`secret.Base64()` where the key is meant to be written.

## [0.1.0] - 2026-11-08

### Added

- Native management of kernel WireGuard (`if_wg`) interfaces on FreeBSD via
  cgo and `libnv`, without shelling out to `wg(8)` or `ifconfig(8)`.
- Key handling: `GeneratePrivateKey`, `GeneratePresharedKey`, `ParseKey`,
  `Key.PublicKey`, base64 formatting and text marshalling.
- `ClientConfig` renders a wg-quick style client `.conf` (Interface: private
  key, addresses, DNS and search domains, MTU, listen port; Peers: public and
  preshared key, allowed IPs, endpoint as `host:port` including DNS names,
  persistent keepalive), with validation.
- `examples/server`: a road-warrior test server that prints a client config
  and the pf commands to enable NAT (it does not change forwarding or the
  firewall itself).
- Lifecycle: `Create`, `Open`, `List`, `Destroy`, `Device.Destroy`,
  `Device.Close`.
- Configuration with single kernel calls: `Device.Configure`, `AddPeer`
  (upsert), `RemovePeer`; peer endpoint (IPv4/IPv6), preshared key, allowed IPs
  (add, replace, remove), persistent keepalive, listen port, user cookie.
  IPv6 link-local endpoints keep their zone.
- Monitoring: `Info`, `Peers`, `Stats` (never contain secrets) and `Secrets`
  (private and preshared keys; root only, otherwise `ErrPermission`).
- `Up`, `Down`, `SetMTU`, `SetTunnelFIB`, `TunnelFIB`.
- Typed errors (`ErrNotFound`, `ErrExists`, `ErrNotWireGuard`,
  `ErrPermission`, ...) and `*OpError` wrapping `syscall.Errno`, also for
  operations that go through go-freebsd-ifc.
- `Open`, `List`, `Destroy` and `Device.Destroy` recognise non-WireGuard
  interfaces by a size-only `SIOCGWG` probe that copies no key material, and
  treat EINVAL, ENOTTY (pflog, pfsync) and EOPNOTSUPP as "not WireGuard".
- Examples: `create`, `peer`, `inspect`, `site-to-site`, `server`.
- Native ioctl tests (`WG_E2E=1`) and e2e tests including real handshake and
  traffic between two kernel interfaces.

### Changed

- `Info`, `Peers` and `Stats` read the configuration without secrets: the C
  bridge validates but never copies the private key or preshared keys, so
  they are not placed in Go memory even for root. Only `Secrets` reads them.
- `Config` rejects a public key that appears in more than one peer
  (`ErrInvalidConfig`, naming both indexes); duplicate prefixes in a peer's
  `AllowedIPs` or `RemoveAllowedIPs` (after masking) are dropped silently.
- `examples/site-to-site` parses the remote subnet and gateway once (netip)
  and requires them to be IPv4.

### Fixed

- A `SIOCGWG` reply with a peer endpoint of a family other than
  `AF_INET`/`AF_INET6` is reported as malformed (`EBADMSG`) instead of the
  endpoint being dropped silently.
- `SetTunnelFIB` with an out-of-range FIB returns the kernel's `EPERM`
  (`ErrPermission`) to unprivileged callers instead of `EINVAL`; the
  bridge's `net.fibs` range check now applies to root only.
- `OpError.Is` maps an errno wrapped inside `Err` (for example
  `fmt.Errorf("...: %w", syscall.EPERM)`) onto the sentinel errors.
- `examples/peer`: `-keepalive 0` now disables persistent keepalive; an
  omitted `-keepalive` leaves it unchanged.

### Notes

- Requires FreeBSD 14.4 or later (and 15.x); the `if_wg` headers of
  14.1-14.3 lack `WGALLOWEDIP_REMOVE_ME` and the build fails there.
- Requires go-freebsd-ifc v1.2.0 (new `clone` package).

[Unreleased]: https://github.com/zombocoder/go-freebsd-wireguard/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/zombocoder/go-freebsd-wireguard/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zombocoder/go-freebsd-wireguard/releases/tag/v0.1.0
