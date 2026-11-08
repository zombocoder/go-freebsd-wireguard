# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/). Releases are v0.x until
WireGuard inside VNET jails lands.

## [Unreleased]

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

### Notes

- Requires FreeBSD 14.4 or later (and 15.x); the `if_wg` headers of
  14.1-14.3 lack `WGALLOWEDIP_REMOVE_ME` and the build fails there.
- Requires go-freebsd-ifc v1.2.0 (new `clone` package).
