# go-freebsd-wireguard v0.1 (host) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A native cgo/libnv Go library that creates, configures and inspects FreeBSD kernel WireGuard (`if_wg`) interfaces on the host, proven by real handshake + traffic tests.

**Architecture:** Public package `wireguard` (module root) holds pure-Go types (keys, configs, validation) plus a FreeBSD `Device` handle that talks to an unexported `backend` interface; the v1 backend is `internal/native` (narrow C bridge: nvlist pack/unpack + `SIOCSWG`/`SIOCGWG`/tunnel-FIB ioctls). Interface lifecycle, flags, MTU, addresses go through `go-freebsd-ifc`, extended with a new public `clone` package.

**Tech Stack:** Go ≥ 1.24, cgo, FreeBSD base `libnv` (`-lnv`), `<dev/wg/if_wg.h>`, `golang.org/x/crypto/curve25519`, `github.com/zombocoder/go-freebsd-ifc` (≥ v1.2.0, local replace during dev), `github.com/zombocoder/go-freebsd-jail` v1.1.0 (e2e tests only).

**Spec:** `docs/superpowers/specs/2026-11-08-go-freebsd-wireguard-design.md`

## Global Constraints

- **NO GIT COMMITS** in any repo (user instruction). Every task ends with "leave changes in working tree". Never run `git add/commit/tag/push`.
- Library code never execs binaries (`wg`, `ifconfig`, `kldload`, `jexec`, ...). E2E tests MAY run `ping`, `jexec`, `ifconfig` to drive/observe traffic; all WireGuard configuration in tests goes through this library.
- FreeBSD 14.x and 15.x amd64. Dev VM: `ssh 192.168.88.50` (FreeBSD 15.1, Go 1.26 at `/usr/local/bin/go`, passwordless `doas -n`, no rsync). `if_wg` is NOT loaded on the VM initially — auto-load path gets exercised.
- Module `github.com/zombocoder/go-freebsd-wireguard`, `go 1.24`. Must `go build ./...` and `go vet ./...` on any GOOS (check with `GOOS=linux` and `GOOS=darwin` on the Mac); off FreeBSD every operation returns `ErrNotSupported`. Note: go-freebsd-ifc packages are `//go:build freebsd` only, so only `_freebsd.go` files may import ifc.
- go.mod: `replace github.com/zombocoder/go-freebsd-ifc => ../go-freebsd-ifc` until the user tags ifc v1.2.0.
- Never return private or preshared keys from `Info`/`Peers`/`Stats`; only `Secrets()`.
- `AddPeer`/`RemovePeer`/`Configure` = exactly one `SIOCSWG` each, never get-modify-set.
- License BSD-2-Clause; repo tooling mirrors `../go-freebsd-jail` (Makefile targets `build test test-e2e lint check examples clean`, README badges, CHANGELOG Keep-a-Changelog, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, `.github/`).
- gofmt clean.

## Review Focus

1. **Non-canonical input** — `AllowedIPs: 10.0.0.5/24` and an IPv4-mapped IPv6 endpoint `[::ffff:1.2.3.4]:51820`: user expects it to work and read back as `10.0.0.0/24` / `1.2.3.4:51820`. → Task 3 unit tests (`TestNormalizePrefix`, `TestNormalizeEndpoint`) + Task 6 e2e readback assertion.
2. **Unprivileged caller** — a monitoring process not running as root: `Info()` works, contains no secrets; `Secrets()` returns `ErrPermission`. → Task 6 `TestUnprivilegedRead` (re-execs test binary as uid 65534).
3. **Large configs** — hundreds of peers: `SIOCGWG` size probe + `ENOSPC` retry must not truncate or fail. → Task 4 `TestNativeManyPeers` (256 peers × 2 AIPs).
4. **Concurrent writers** — many goroutines calling `AddPeer` on the same device: every peer ends up present (proves no RMW). → Task 6 `TestConcurrentAddPeer`.
5. **Use after Close / after Destroy** — calls on a closed handle return `ErrClosed`; on an interface destroyed elsewhere return `ErrNotFound`, not a raw errno or panic. → Task 5 `TestUseAfterCloseAndDestroy`.

## VM workflow (used by every FreeBSD step)

`scripts/vm.sh` (created in Task 2; Task 1 uses the inline form) syncs the three sibling dirs to `~/dev/wg-work/` on the VM (NOT `~/dev/go-freebsd-*`, which hold other copies — do not overwrite them) and runs a command in the given repo dir:

```sh
#!/bin/sh
# usage: scripts/vm.sh <repo-dir-name> <command...>
set -eu
VM=${VM:-192.168.88.50}
cd "$(dirname "$0")/../.."
repo=$1; shift
COPYFILE_DISABLE=1 tar -czf - --exclude .git --exclude '._*' \
  go-freebsd-ifc go-freebsd-wireguard \
  | ssh "$VM" 'rm -rf ~/dev/wg-work && mkdir -p ~/dev/wg-work && tar -C ~/dev/wg-work -xzf -'
ssh "$VM" "cd ~/dev/wg-work/$repo && $*"
```

Root commands use `doas -n /usr/local/bin/go ...`. E2E env for ifc tests: `IFCLIB_E2E=1`.

---

### Task 1: go-freebsd-ifc — public `clone` package

**Files (in `../go-freebsd-ifc`):**
- Create: `clone/doc.go`, `clone/api.go` (`//go:build freebsd`), `clone/api_test.go`
- Modify: `CHANGELOG.md` (`## [Unreleased]` → `### Added`), `README.md` (package list), `FEATURES.md` if it lists packages

**Interfaces:**
- Produces: `clone.Create(name string) (string, error)` — `name` is a full name with unit (`"wg0"`) or a bare driver (`"wg"`, kernel picks unit); returns actual name; loads `if_<driver>` and retries on EINVAL (existing `cloneops.Create` behaviour). `clone.Destroy(name string) error`. Errors wrap `internal/syscall` errors so `errors.Is(err, syscall.EEXIST)` works for an existing name (verify `isyscall.Ioctl` returns something `errors.Is`-compatible with `syscall.Errno`; if not, wrap so it is).

- [ ] **Step 1: Write failing tests** (`IFCLIB_E2E=1`, root, same skip helpers as `tun/api_test.go`)

```go
func TestCreateDestroyNamed(t *testing.T)   // Create("tun4242") == "tun4242"; ifc.Get finds it; Destroy; ifc.Get → ErrNotFound
func TestCreateBareDriver(t *testing.T)     // Create("tun") → strings.HasPrefix(name,"tun") && name != "tun"; Destroy
func TestCreateDuplicate(t *testing.T)      // Create("tun4243") twice → second errors.Is(err, syscall.EEXIST)
func TestCreateLoadsModule(t *testing.T)    // Create("wg") succeeds (if_wg not loaded on fresh VM); name starts with "wg"; Destroy
func TestNameTooLong(t *testing.T)          // Create(strings.Repeat("a",16)) → error, no syscall needed (runs without root)
```

- [ ] **Step 2: Run, expect FAIL (package missing)**
Run: `ssh 192.168.88.50` sync as in VM workflow, then `cd ~/dev/wg-work/go-freebsd-ifc && doas -n env IFCLIB_E2E=1 /usr/local/bin/go test -v ./clone/`
Expected: build failure `no Go files` / undefined `Create`.

- [ ] **Step 3: Implement `clone/api.go`** as thin wrappers over `internal/cloneops` with `fmt.Errorf("clone create %s: %w", ...)`. `doc.go` in the style of `tun/doc.go`.

- [ ] **Step 4: Run, expect PASS** (same command) and `go vet ./... && gofmt -l .` empty on the VM.

- [ ] **Step 5: CHANGELOG entry** under `[Unreleased]`: "`clone.Create(name)` / `clone.Destroy(name)`: create and destroy any cloned interface by exact name (e.g. `wg0`), loading `if_<driver>` when needed." Leave in working tree (no commit). Tell the user ifc needs a v1.2.0 tag.

---

### Task 2: wireguard module scaffold, keys, errors

**Files:**
- Create: `go.mod`, `Makefile`, `scripts/vm.sh` (from VM workflow, `chmod +x`), `.gitignore` (copy jail's), `LICENSE` (copy `../go-freebsd-jail/LICENSE`), `doc.go` (package doc), `key.go`, `errors.go`, `tests/unit/key_test.go`, `tests/unit/errors_test.go`

**Interfaces:**
- Produces (pure Go, all OSes):
  - `type Key [32]byte`; `const KeySize = 32`
  - `func GeneratePrivateKey() (Key, error)` — `crypto/rand`, then clamp: `k[0] &= 248; k[31] = (k[31] & 127) | 64`
  - `func GeneratePresharedKey() (Key, error)` — random, unclamped
  - `func ParseKey(s string) (Key, error)` — std base64, must decode to exactly 32 bytes, else error wrapping `ErrInvalidKey`
  - `func (k Key) PublicKey() Key` — `curve25519.X25519(k[:], curve25519.Basepoint)`
  - `func (k Key) String() string`, `func (k Key) IsZero() bool`, `MarshalText`/`UnmarshalText`
  - errors.go: `ErrNotSupported, ErrNotFound, ErrExists, ErrNotWireGuard, ErrPermission, ErrInvalidKey, ErrInvalidConfig, ErrClosed` (`errors.New("wireguard: ...")`);
    `type OpError struct{ Op, Iface string; Err error }` with `Error()` = `"wireguard: <op> <iface>: <err>"`, `Unwrap() error`, and `Is(target error) bool` mapping: `EPERM`,`EACCES`→`ErrPermission`; `ENXIO`,`ENOENT`→`ErrNotFound`; `EEXIST`→`ErrExists`. Use `syscall.Errno` (exists on all GOOS).

- [ ] **Step 1: go.mod / Makefile / scripts**
  go.mod: module path, `go 1.24`, require `golang.org/x/crypto` (latest), `github.com/zombocoder/go-freebsd-ifc v1.2.0` + replace `../go-freebsd-ifc`. Makefile = jail's targets plus `vm-test` (`scripts/vm.sh go-freebsd-wireguard /usr/local/bin/go test ./...`) and `vm-e2e` (`scripts/vm.sh go-freebsd-wireguard doas -n /usr/local/bin/go test -count=1 -v -tags=e2e ./tests/e2e/...`).

- [ ] **Step 2: Write failing unit tests**

```go
// RFC 7748 §6.1 Alice
func TestPublicKeyVector(t *testing.T) {
    priv := mustHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    want := mustHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    // wireguard.Key(priv).PublicKey() == want
}
func TestGeneratePrivateKeyClamped(t *testing.T) // k[0]&7==0, k[31]&128==0, k[31]&64!=0, !IsZero, two calls differ
func TestParseKeyRoundTrip(t *testing.T)        // ParseKey(k.String()) == k; JSON marshal of struct{K Key} gives quoted base64 and unmarshals back
func TestParseKeyInvalid(t *testing.T)          // "", "not-base64!", base64 of 31 bytes, of 33 bytes → errors.Is(err, ErrInvalidKey)
func TestOpErrorIs(t *testing.T)                // &OpError{Op:"set",Iface:"wg0",Err:syscall.EPERM}: Is(ErrPermission), Is(syscall.EPERM), !Is(ErrNotFound); ENXIO→ErrNotFound; EEXIST→ErrExists; message == "wireguard: set wg0: operation not permitted"
```

- [ ] **Step 3: Run `go test ./tests/unit/` on the Mac** → FAIL (undefined).
- [ ] **Step 4: Implement `key.go`, `errors.go`, `doc.go`.**
- [ ] **Step 5: Run `go test ./tests/unit/` on Mac and `make vm-test`** → PASS; `GOOS=linux go vet ./...` clean. Leave in working tree.

---

### Task 3: Config / Peer types, validation and normalization (pure Go)

**Files:**
- Create: `config.go` (Config, PeerConfig, validation), `peer.go` (Peer, PeerStats, DeviceInfo, Secrets), `internal/native/types.go` (no build tag: plain data types shared with the C layer), `convert.go` (public ↔ native conversion, no build tag), `config_test.go` at module root (`package wireguard`, white-box: `toNative` is unexported)

**Interfaces:**
- Consumes: `Key`, `ErrInvalidConfig` (Task 2)
- Produces:
  - Public types exactly as spec §5: `Config{PrivateKey *Key; ListenPort *uint16; UserCookie *uint32; ReplacePeers bool; Peers []PeerConfig}`, `PeerConfig{PublicKey Key; Remove bool; PresharedKey *Key; Endpoint *netip.AddrPort; PersistentKeepaliveInterval *time.Duration; ReplaceAllowedIPs bool; AllowedIPs, RemoveAllowedIPs []netip.Prefix}`, `DeviceInfo{Name string; PublicKey Key; ListenPort uint16; UserCookie uint32; Peers []Peer}`, `Peer{PublicKey Key; Endpoint netip.AddrPort; AllowedIPs []netip.Prefix; PersistentKeepaliveInterval time.Duration; LastHandshake time.Time; RxBytes, TxBytes uint64}`, `PeerStats{PublicKey Key; LastHandshake time.Time; RxBytes, TxBytes uint64}`, `Secrets{PrivateKey Key; PresharedKeys map[Key]Key}`.
  - `internal/native` data types:
    ```go
    type AllowedIP struct { Prefix netip.Prefix; Remove bool }
    type PeerData struct {
        PublicKey [32]byte; Remove bool
        PresharedKey *[32]byte; Endpoint *netip.AddrPort; Keepalive *uint16
        ReplaceAllowedIPs bool; AllowedIPs []AllowedIP
        LastHandshake time.Time; RxBytes, TxBytes uint64 // get only
    }
    type DeviceData struct {
        PrivateKey, PublicKey *[32]byte // PublicKey: get only
        ListenPort *uint16; UserCookie *uint32
        ReplacePeers bool; Peers []PeerData
    }
    ```
  - `func (c Config) toNative() (*native.DeviceData, error)` and `func (p PeerConfig) toNative() (native.PeerData, error)` — validate + normalize; errors wrap `ErrInvalidConfig` naming the field.
  - `func infoFromNative(name string, d *native.DeviceData) DeviceInfo` (drops secrets), `func secretsFromNative(d *native.DeviceData) (Secrets, error)`.

Validation rules: PublicKey not zero; keepalive ≥ 0, ≤ 65535s, whole seconds; prefixes `IsValid()`, then `Masked()`; endpoint `IsValid()`, port ≠ 0, addr `Unmap()`ed, zone dropped; a prefix in both AllowedIPs and RemoveAllowedIPs → error; `Remove: true` combined with any other field set → error. AllowedIPs map to `AllowedIP{Prefix}` followed by RemoveAllowedIPs as `AllowedIP{Prefix, Remove:true}`.

`secretsFromNative`: if `PublicKey != nil && PrivateKey == nil` → `ErrPermission`. PresharedKeys map contains only non-zero PSKs.

- [ ] **Step 1: Failing tests** (`config_test.go`)

```go
func TestNormalizePrefix(t *testing.T)    // AllowedIPs 10.0.0.5/24 → native Prefix 10.0.0.0/24; 2001:db8::1/64 → 2001:db8::/64
func TestNormalizeEndpoint(t *testing.T)  // [::ffff:1.2.3.4]:51820 → 1.2.3.4:51820 (Is4())
func TestKeepalive(t *testing.T)          // 25s → *Keepalive==25; 0 → 0; 1500ms → ErrInvalidConfig; 65536s → ErrInvalidConfig; -1s → ErrInvalidConfig; nil → nil
func TestRejects(t *testing.T)            // zero PublicKey; port 0 endpoint; invalid prefix; same prefix in add+remove; Remove+AllowedIPs  → each errors.Is(err, ErrInvalidConfig)
func TestRemoveAllowedIPsFlag(t *testing.T) // AllowedIPs [a], RemoveAllowedIPs [b] → native [{a,false},{b,true}]
func TestInfoDropsSecrets(t *testing.T)   // native with PrivateKey + PSK set → DeviceInfo has no field carrying them (compile-time: just check fields copied); Secrets() returns them; PSK zero → not in map
func TestSecretsPermission(t *testing.T)  // PublicKey set, PrivateKey nil → errors.Is(err, ErrPermission)
```

- [ ] **Step 2: `go test .` on Mac** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: `go test ./...` on Mac + `make vm-test`** → PASS. Leave in working tree.

---

### Task 4: Native C bridge — `SIOCSWG` / `SIOCGWG` / tunnel FIB

**Files:**
- Create: `internal/native/bridge.h`, `internal/native/bridge.c`, `internal/native/native_freebsd.go` (cgo marshalling + exported Go funcs), `internal/native/native_freebsd_test.go` (root + `WG_E2E=1`)

**Interfaces:**
- Consumes: `native.DeviceData` etc. (Task 3), `clone.Create/Destroy` (Task 1, tests only)
- Produces (freebsd only):
  ```go
  func Set(ifname string, d *DeviceData) error        // one SIOCSWG; returns syscall.Errno on kernel error
  func Get(ifname string) (*DeviceData, error)        // SIOCGWG with size probe
  func SetTunnelFIB(ifname string, fib int) error     // SIOCSTUNFIB, ifreq.ifr_fib
  func TunnelFIB(ifname string) (int, error)          // SIOCGTUNFIB
  ```
  Errors are bare `syscall.Errno` (wrapping into `OpError` is the public layer's job). `ifname` ≥ 16 bytes → `syscall.ENAMETOOLONG`.

C bridge contract (`bridge.h`):
```c
struct wgb_aip    { int family; uint8_t addr[16]; uint8_t cidr; int remove; };
struct wgb_peer   { uint8_t pubkey[32]; int remove;
                    int has_psk; uint8_t psk[32];
                    int has_endpoint; struct sockaddr_storage endpoint;
                    int has_keepalive; uint16_t keepalive;
                    int replace_aips; struct wgb_aip *aips; size_t naips;
                    uint64_t hs_sec, hs_nsec, rx, tx; };          /* get only */
struct wgb_device { int has_privkey; uint8_t privkey[32];
                    int has_pubkey;  uint8_t pubkey[32];         /* get only */
                    int has_port; uint16_t port; int has_cookie; uint32_t cookie;
                    int replace_peers; struct wgb_peer *peers; size_t npeers; };
int  wgb_set(const char *ifname, const struct wgb_device *d);      /* 0 or errno */
int  wgb_get(const char *ifname, struct wgb_device **out);         /* 0 or errno; *out malloc'd */
void wgb_free(struct wgb_device *d);                               /* explicit_bzero keys, free all */
int  wgb_set_tunfib(const char *ifname, int fib);
int  wgb_get_tunfib(const char *ifname, int *fib);
```
- nvlist keys/types exactly as spec §4. Peer entries only include keys whose `has_*` is set; `remove`/`replace-allowedips`/`replace-peers` added only when true; AIP `flags` = `WGALLOWEDIP_REMOVE_ME` when remove.
- Endpoint binary = `sockaddr_in` (16 B, `sin_len` set) or `sockaddr_in6` (28 B).
- `last-handshake-time` is a 16-byte `{uint64 sec; uint64 nsec}`; `0/0` → Go zero `time.Time`.
- Each C function opens its own `socket(AF_INET, SOCK_DGRAM)`, closes it (fd-per-call: Claude's call, no shared state → safe for concurrency and for the later jail executor). Fall back to `AF_INET6` then `AF_LOCAL` if `EAFNOSUPPORT`.
- `wgb_get`: ioctl with `wgd_size=0` → size; malloc; ioctl; on `ENOSPC` loop (max 8 tries); `nvlist_unpack`; any type mismatch → `EBADMSG`. `explicit_bzero` packed buffers before free, both directions.
- Go side builds the C structs with `C.calloc` (cgo pointer rules forbid Go memory holding pointers), `explicit_bzero`-equivalent (`C.explicit_bzero`) + `C.free` in a deferred cleanup. `#cgo LDFLAGS: -lnv`.

- [ ] **Step 1: Failing tests** (`native_freebsd_test.go`, package `native`, skip unless root and `WG_E2E=1`; each test creates `wgN` via `clone.Create("wg")` with `t.Cleanup(clone.Destroy)`)

```go
func TestNativeRoundTrip(t *testing.T)
// Set{PrivateKey: k, ListenPort: 51900, UserCookie: 7, Peers:[{PublicKey:p, PresharedKey:&psk,
//   Endpoint:&192.0.2.1:51820, Keepalive:&25, AllowedIPs:[10.1.0.0/24, fd00::/64]}]}
// Get → PrivateKey==k, PublicKey==curve25519(k), *ListenPort==51900, *UserCookie==7,
//   1 peer: PublicKey==p, *PresharedKey==psk, *Endpoint==192.0.2.1:51820, *Keepalive==25,
//   AllowedIPs == {10.1.0.0/24, fd00::/64} (order-insensitive), LastHandshake.IsZero(), Rx==Tx==0
func TestNativeIPv6Endpoint(t *testing.T)   // endpoint [2001:db8::1]:51820 round-trips
func TestNativeRemoveAllowedIP(t *testing.T) // add a,b; Set peer with AllowedIPs [{b,Remove:true}] → Get shows only a
func TestNativeReplaceAllowedIPs(t *testing.T) // add a,b; ReplaceAllowedIPs + [c] → only c
func TestNativeRemovePeer(t *testing.T)     // two peers; Set{Peers:[{PublicKey:p1, Remove:true}]} → only p2
func TestNativeReplacePeers(t *testing.T)   // two peers; Set{ReplacePeers:true, Peers:[p3]} → only p3
func TestNativeManyPeers(t *testing.T)      // 256 peers × 2 AIPs in one Set → Get returns 256 peers, 512 AIPs
func TestNativeNotWireGuard(t *testing.T)   // Get("lo0") → error (record which errno in a comment; Task 5 maps it)
func TestNativeMissingIface(t *testing.T)   // Get("wg9999") → errors.Is(err, syscall.ENXIO) (adjust to actual errno observed, then pin it)
func TestNativeTunnelFIB(t *testing.T)      // SetTunnelFIB(0) ok, TunnelFIB()==0; SetTunnelFIB(4096) → error (EINVAL)
```

- [ ] **Step 2: `make vm-e2e`-style run of just this package** → FAIL:
`scripts/vm.sh go-freebsd-wireguard doas -n env WG_E2E=1 /usr/local/bin/go test -count=1 -v ./internal/native/`
- [ ] **Step 3: Implement bridge.c / bridge.h / native_freebsd.go.**
- [ ] **Step 4: Same command → PASS**; also run with `-race`. Then `GOOS=linux go build ./...` on Mac still succeeds (native has no non-freebsd Go files except types.go). Leave in working tree.

---

### Task 5: Public Device — lifecycle, interface ops, tunnel FIB, non-FreeBSD stubs

**Files:**
- Create: `device.go` (Device struct, `backend` interface, Name/Close, shared helpers; no build tag), `wireguard_freebsd.go` (Create/Open/List/Destroy + `localBackend`), `wireguard_other.go` (`//go:build !freebsd`: Create/Open/List/Destroy return `ErrNotSupported`; no backend), `tests/e2e/helpers_test.go`, `tests/e2e/lifecycle_test.go` (`//go:build e2e && freebsd`)

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces:
  ```go
  type backend interface {
      set(name string, d *native.DeviceData) error
      get(name string) (*native.DeviceData, error)
      setUp(name string, up bool) error
      setMTU(name string, mtu int) error
      destroy(name string) error
      setTunnelFIB(name string, fib int) error
      tunnelFIB(name string) (int, error)
  }
  type Device struct { name string; b backend; closed atomic.Bool }
  func Create(name string) (*Device, error)
  func Open(name string) (*Device, error)
  func List() ([]string, error)            // sorted
  func Destroy(name string) error
  func (d *Device) Name() string
  func (d *Device) Close() error           // idempotent; never touches kernel
  func (d *Device) Destroy() error         // destroys + marks closed
  func (d *Device) Up() error; Down() error; SetMTU(mtu int) error
  func (d *Device) SetTunnelFIB(fib int) error; TunnelFIB() (int, error)
  func (d *Device) do(op string, f func() error) error // ErrClosed check + OpError wrap
  ```
  `device.go` must not import ifc or native's freebsd funcs (only `native` types) so it builds everywhere; methods on non-FreeBSD are unreachable (no constructor) but compile.
- Behaviour:
  - `Create(name)`: name empty or ≥16 bytes → `ErrInvalidConfig`. If `ifc.Get(name)` finds it → `OpError{Err: ErrExists}`. If name matches `^wg[0-9]+$` → `clone.Create(name)`; else `clone.Create("wg")` then `ifc.Rename(tmp, name)`, destroying `tmp` if rename fails (Claude's call: lets users name tunnels `vpn0`).
  - `Open(name)`: `ifc.Get` not found → `ErrNotFound`; `native.Get` fails with the errno observed for `lo0` in Task 4 → `ErrNotWireGuard`.
  - `List()`: `ifc.List()`, keep names for which `native.Get` succeeds.
  - Every Device op on an interface that disappeared → error `Is(ErrNotFound)` (map via OpError; if ifc returns its own not-found, translate).
- [ ] **Step 1: e2e helpers** — `skipIfNotRoot`, `newDevice(t) *wireguard.Device` (unique name `fmt.Sprintf("wgt%d", n)` via atomic counter + pid-derived base, `t.Cleanup(Destroy)`), `mustKey(t)`.
- [ ] **Step 2: Failing tests** (`lifecycle_test.go`)

```go
func TestCreateOpenListDestroy(t *testing.T) // Create("wg4100") → Name()=="wg4100"; List contains it; Open ok; Destroy; Open → ErrNotFound; List lacks it
func TestCreateCustomName(t *testing.T)      // Create("vpntest0") → ifc.Get("vpntest0") ok; Open ok; no leftover wgN in List
func TestCreateDuplicate(t *testing.T)       // second Create same name → errors.Is(err, ErrExists)
func TestOpenNotWireGuard(t *testing.T)      // Open("lo0") → ErrNotWireGuard; List never contains "lo0"
func TestUpDownMTU(t *testing.T)             // Up → ifc.Get flags IsUp; SetMTU(1380) → ifc.Get MTU==1380; Down → !IsUp
func TestTunnelFIB(t *testing.T)             // SetTunnelFIB(0); TunnelFIB()==0
func TestUseAfterCloseAndDestroy(t *testing.T) // d.Close(); d.Up() → ErrClosed; Close again nil.
                                              // d2 := Open; Destroy(name) via package func; d2.Up() → ErrNotFound; d2.Info() (after Task 6) → ErrNotFound
func TestCreateInvalidName(t *testing.T)     // "" and 16-char name → ErrInvalidConfig
```
Plus a unit test (all OS) `tests/unit/notsupported_test.go` with `//go:build !freebsd`: Create/Open/List/Destroy → `ErrNotSupported`.

- [ ] **Step 3: Run** `make vm-e2e` → FAIL; `go test ./tests/unit/` on Mac → FAIL.
- [ ] **Step 4: Implement.**
- [ ] **Step 5: Run both → PASS**; `GOOS=linux go vet ./... && GOOS=darwin go vet ./...` clean. Leave in working tree.

---

### Task 6: Configure / AddPeer / RemovePeer / Info / Peers / Stats / Secrets

**Files:**
- Modify: `device.go` (methods below; they only call `d.b.set/get` + Task 3 conversions)
- Create: `tests/e2e/config_test.go`

**Interfaces:**
- Consumes: Task 3 conversions, Task 5 `Device.do`/backend.
- Produces:
  ```go
  func (d *Device) Configure(cfg Config) error
  func (d *Device) AddPeer(p PeerConfig) error      // set{Peers:[p]}; p.Remove must be false (else ErrInvalidConfig)
  func (d *Device) RemovePeer(pub Key) error        // set{Peers:[{PublicKey:pub, Remove:true}]}; removing unknown key → nil (kernel semantics)
  func (d *Device) Info() (DeviceInfo, error)
  func (d *Device) Peers() ([]Peer, error)
  func (d *Device) Stats() ([]PeerStats, error)
  func (d *Device) Secrets() (Secrets, error)
  ```
  Peers sorted by `PublicKey.String()`; AllowedIPs sorted (v4 before v6, then addr, then bits) for deterministic output.
- [ ] **Step 1: Failing tests**

```go
func TestConfigureReadBack(t *testing.T)   // Configure{PrivateKey, ListenPort 51910, UserCookie 3} → Info: PublicKey==priv.PublicKey(), ListenPort 51910, UserCookie 3, no peers
func TestListenPortZero(t *testing.T)      // ListenPort 0 then Up → Info().ListenPort != 0 (kernel picks)
func TestAddPeerUpsert(t *testing.T)       // AddPeer(p, AIP 10.2.0.0/24, keepalive 25s, endpoint 192.0.2.7:51820);
                                           // AddPeer(p, AIP 10.3.0.5/24) → one peer, AIPs {10.2.0.0/24, 10.3.0.0/24} (normalized!), keepalive still 25s, endpoint unchanged
func TestAddPeerReplaceAndRemoveAIPs(t *testing.T) // ReplaceAllowedIPs → only new; RemoveAllowedIPs → removed
func TestRemovePeer(t *testing.T)          // two peers, RemovePeer(p1) → only p2; RemovePeer(unknown) → nil
func TestReplacePeers(t *testing.T)        // Configure{ReplacePeers:true, Peers:[p3]} → only p3
func TestSecrets(t *testing.T)             // PSK set on p1, none on p2 → Secrets.PrivateKey==priv, PresharedKeys=={p1:psk}
func TestClearPresharedKey(t *testing.T)   // AddPeer(p1, PresharedKey:&Key{}) → Secrets.PresharedKeys lacks p1
func TestStats(t *testing.T)               // Stats() len==peers, keys match, Rx/Tx==0, LastHandshake zero
func TestConcurrentAddPeer(t *testing.T)   // 32 goroutines × AddPeer(distinct key) → Peers() has exactly 32
func TestIPv4MappedEndpointReadBack(t *testing.T) // endpoint [::ffff:192.0.2.9]:51820 → Peers()[0].Endpoint == 192.0.2.9:51820
func TestUnprivilegedRead(t *testing.T)
// root: create+configure device with PSK; copy os.Executable() to a 0755 file in a 0755 temp dir;
// exec it with SysProcAttr.Credential{Uid:65534,Gid:65534}, args -test.run=^TestUnprivilegedHelper$, env WG_HELPER_IFACE=<name>;
// expect exit 0. TestUnprivilegedHelper (skips unless WG_HELPER_IFACE set): Open ok; Info ok with correct PublicKey;
// Secrets → errors.Is(err, ErrPermission); Configure → errors.Is(err, ErrPermission).
```
- [ ] **Step 2: `make vm-e2e`** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: `make vm-e2e` (with `-race` once)** → PASS. Leave in working tree.

---

### Task 7: Real traffic e2e (handshake + ping)

**Files:**
- Create: `tests/e2e/traffic_test.go`; go.mod gains `github.com/zombocoder/go-freebsd-jail v1.1.0` (test-only import)

**Topology (Claude's call; verify, then document in the file header):** both `wg` interfaces are created and fully configured on the host via this library; endpoints `127.0.0.1:51930` / `127.0.0.1:51931`. Side B is then moved into a throwaway VNET jail (`jail.Config{Name, Path:"/", Persist:true, VNET:true}`, then `ifc.MoveToVNET(b, jid)`). The wg UDP socket is expected to stay in the host vnet (if_wg keeps the creating vnet's credential), so both endpoints still meet on host loopback while the tunnel addresses live in different stacks. Inside the jail via `jexec`: `ifconfig <b> inet 10.99.0.2/24 up`; on host: `ip.Add4(a, 10.99.0.1/24)` + `Up()`.
**Fallback if B's socket follows it into the jail** (A's handshake never completes): add an `epair` — host side `192.168.250.1/30` via `ip.Add4`, jail side moved in with `ifc.MoveToVNET` and addressed via `jexec ifconfig ... 192.168.250.2/30 up`. Configure B (on the host, before the move) with peer endpoint `192.168.250.1:51930`, and A with peer endpoint `192.168.250.2:51931`. Endpoints are plain data, so configuring B before the move is fine either way. Record which topology worked in the test file header.

- [ ] **Step 1: Failing test**

```go
func TestHandshakeAndTraffic(t *testing.T)
// setup as above, all cleanup via t.Cleanup (jail.Remove, Destroy both, epair if used)
// host: exec.Command("ping","-c","3","-t","10","10.99.0.2") → exit 0
// a.Stats()[0]: LastHandshake within 30s of now; RxBytes>0; TxBytes>0
// a.Peers()[0].Endpoint == 127.0.0.1:51931 (or epair address)
// after a second ping, RxBytes strictly increased
```
- [ ] **Step 2: `make vm-e2e`** → FAIL (before helpers exist) then iterate the topology until PASS. If neither topology works, stop and report findings to the user rather than weakening the assertions.
- [ ] **Step 3: Run the whole e2e suite twice in a row** (`-count=2`) to prove cleanup; check `ifconfig -l` on the VM shows no leftover `wg`/`vpntest`/`epair` interfaces and `jls` shows no test jails. Leave in working tree.

---

### Task 8: Examples, docs, CI, repo hygiene

**Files:**
- Create: `examples/create/main.go` (Create wg0 + Configure key/port + Up, prints public key), `examples/peer/main.go` (flags `-iface -pubkey -allowed -endpoint -keepalive -remove`), `examples/inspect/main.go` (prints Info like `wg show`, `-secrets` flag), `examples/site-to-site/main.go` (Create, Configure, AddPeer, `ip.Add4`, `route.AddRoute4` for the remote subnet; flags for all values). All examples `//go:build freebsd` with a `doc.go`/`main_other.go` that prints "FreeBSD only" so `go build ./...` works everywhere.
- Create: `README.md` (badges like jail's; requirements; install; quick start = spec §4 example made compilable; API overview; privilege notes: `Secrets` root-only, `Info` unprivileged; "Not yet: VNET jails" section), `CHANGELOG.md` (`## [Unreleased]` / `### Added` list), `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `FEATURES.md` (adapt from jail), `.github/` (adapt jail's ci.yml: lint+non-FreeBSD build job, FreeBSD 14.5 & 15.1 QEMU job running `go test ./...` and `go test -tags=e2e ./tests/e2e/...` and native tests with `WG_E2E=1` as root; dependabot, templates, FUNDING).
- Note in README/CHANGELOG: CI requires go-freebsd-ifc v1.2.0 published (replace directive must be dropped once tagged).

- [ ] **Step 1:** Write examples; `make examples` on VM builds all; `GOOS=linux go build ./...` on Mac succeeds.
- [ ] **Step 2:** Run `examples/create` + `examples/inspect` on VM as root against `wg4200`; output shows the public key and listen port; then `examples/peer -remove` works; destroy.
- [ ] **Step 3:** Docs/CI files. `make check` (gofmt + vet) passes on Mac and VM; `go mod tidy -diff` empty.
- [ ] **Step 4: Final verification**: `make vm-test`, `make vm-e2e`, native suite with `WG_E2E=1`, ifc `clone` suite — all PASS; report results with output to the user. Leave everything in working tree; remind user to tag ifc v1.2.0 and then drop the replace.
