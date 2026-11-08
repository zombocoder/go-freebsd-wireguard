# Contributing to go-freebsd-wireguard

Thanks for your interest in improving the library! Bug reports, fixes, tests,
examples and documentation are all welcome.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
Security problems should be reported privately, see [SECURITY.md](SECURITY.md).

## Getting Started

### Prerequisites

- FreeBSD 14.4+ or 15.x on amd64 (arm64 should work but is untested;
  14.1-14.3 lack `WGALLOWEDIP_REMOVE_ME` in the `if_wg` headers and do not
  build)
- Go 1.24+ (`pkg install go`)
- The base system C compiler and `libnv` (both in base)
- Root (or `doas`) for the native and e2e tests

A FreeBSD virtual machine is the most comfortable setup: tests create and
remove WireGuard interfaces and a VNET jail.

The library is FreeBSD-only: there are no stubs for other systems, so build
and test on FreeBSD.

### go-freebsd-ifc

Interface create/destroy comes from the `clone` package of
[go-freebsd-ifc](https://github.com/zombocoder/go-freebsd-ifc) v1.2.0. To
work on both at once, add a temporary
`replace github.com/zombocoder/go-freebsd-ifc => ../go-freebsd-ifc` (or a
`go.work`) and do not commit it.

## Running Tests

| Command | Runs as | What it covers |
|---|---|---|
| `make test` | any user, FreeBSD | Unit tests: keys, config validation, client config, errors. |
| `make test-race` | FreeBSD | Same with `-race`; needs `-exec "proccontrol -m aslr -s disable"` (otherwise the race binary silently runs nothing). |
| `doas make test-native` | root, FreeBSD | `internal/native` ioctl tests (`WG_E2E=1`). |
| `doas make test-e2e` | root, FreeBSD | `tests/e2e` (build tag `e2e`): lifecycle, configuration, privileges, and real traffic between two interfaces. |

### Traffic test topology

`tests/e2e/traffic_test.go` creates two wg interfaces on the host, configures
them fully through this library, then moves one into a throwaway VNET jail.
if_wg creates its UDP socket with the credentials of the creating process, so
the moved interface's socket stays in the host vnet: both endpoints meet on
host loopback (`127.0.0.1:51930` and `:51931`) while the tunnel addresses live
in different network stacks, forcing `ping` through the tunnel.

## Writing Tests

- **Test first.** Write a test that fails for the right reason, then the fix.
- **Check independently.** Where possible verify with the system (`ifconfig`,
  `ping`) rather than only with the library's getters. Tests may run those
  tools to observe or drive traffic; all WireGuard configuration in tests
  must go through this library.
- **Never** touch existing interfaces; use unique names and `t.Cleanup` so
  interfaces and jails are removed even when a test fails.

## Continuous Integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push to
`main` and every pull request:

- **Lint** (Linux): `gofmt` and `go mod tidy -diff`.
- **FreeBSD 14.5 and 15.1** (QEMU VMs via
  [vmactions/freebsd-vm](https://github.com/vmactions/freebsd-vm)): `go vet`
  (also with the `e2e` tag), build, unit tests, race tests, native tests and
  the e2e suite as root.

## Code Style

- Standard Go conventions; `gofmt` is enforced by CI.
- Doc comments on all exported identifiers.
- Wrap errors in `*OpError` and keep the sentinel errors reachable with
  `errors.Is`.
- Validate input before any system call.
- Never return private or preshared keys from `Info`, `Peers` or `Stats`.
- Do not shell out to `wg`, `ifconfig` or `kldload` in library code.
- All cgo lives in `internal/native`; free every C allocation and wipe key
  material before freeing it.

## Submitting Changes

1. Create a branch from `main`.
2. Make the change with tests; update doc comments, README and examples when
   the public API changes, and add an entry to [CHANGELOG.md](CHANGELOG.md)
   under "Unreleased".
3. Run `make check` and, on FreeBSD, `doas make test-native test-e2e`.
4. Open a pull request; the template has a short checklist. CI must be green.

Commit messages: `type(scope): summary`, a blank line, then what changed and
why. Common types are `feat`, `fix`, `docs`, `test`, `refactor`, `ci`, `chore`.

## Architecture Overview

```
*.go            Public API: keys, Config, ClientConfig, Device, errors
internal/native cgo bridge: SIOCSWG/SIOCGWG with libnv, tunnel FIB ioctls
examples/       Example programs
tests/unit/     Unit tests (FreeBSD, any user)
tests/e2e/      E2E tests (FreeBSD, root, build tag e2e)
```

## Where Help Is Wanted

- **WireGuard in VNET jails** (`OpenInJail`), executing in the jail's network
  context without `jail_attach` from goroutines
- **arm64** testing
- More examples (mesh setups, key rotation)

Questions and design discussions are welcome in GitHub issues.
