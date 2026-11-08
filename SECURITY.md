# Security Policy

## Supported versions

Security fixes are made on the `main` branch and released as a new patch or
minor version of the latest release.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report them privately through GitHub:
[Report a vulnerability](https://github.com/zombocoder/go-freebsd-wireguard/security/advisories/new)
(Security tab -> "Report a vulnerability").

Include what you can of:

- the affected function and the commit you tested;
- the FreeBSD version (`freebsd-version -ku`) and architecture;
- steps or a minimal program that reproduces the problem;
- the impact you expect (key disclosure, privilege issue, wrong interface
  modified, memory corruption, ...).

You should get a first response within a week. Once a fix is available, the
advisory is published with credit to the reporter unless you prefer otherwise.

## Scope

This library configures kernel WireGuard interfaces through ioctls and
`libnv` via cgo and is used by privileged processes, so key handling is what
matters most. Of particular interest are:

- private or preshared keys leaking through `Info`, `Peers`, `Stats`, error
  messages, or memory the library fails to wipe;
- `Secrets` returning data to a caller without the required privilege;
- operations that act on a different interface than requested (for example
  `Destroy` on a non-WireGuard interface);
- input that reaches the kernel without the validation callers would expect
  (keys, endpoints, allowed IPs, keepalive);
- memory-safety bugs in the cgo layer (`internal/native`).

## Known limitations

- **libnv allocation failures.** Key material passed to or read from the
  kernel goes through `libnv` nvlists. The library zeroes every nvlist value
  and packed buffer it owns before freeing it, but if `libnv` itself runs out
  of memory inside `nvlist_move_*` or `nvlist_pack`, or `nvlist_unpack` fails
  on a malformed or truncated reply (or on ENOMEM), it frees its own partial
  copies of binary values without zeroing them. This cannot be fixed from
  outside `libnv`.
- **Secrets in Go memory.** `Secrets()` necessarily returns the private and
  preshared keys in Go memory (`Key` values). Go does not zero memory when it
  is freed and may copy values (stack growth, garbage collection), so these
  keys can remain in the process's memory after use. Call `Secrets()` only
  when the keys are needed. The same applies to keys you pass in to
  `Configure` and `AddPeer` (your `Key` values and the library's copies of
  them). `Info`, `Peers` and `Stats` never copy keys out of the C layer.

Bugs in the FreeBSD WireGuard driver itself should be reported to the
[FreeBSD security team](https://www.freebsd.org/security/).
