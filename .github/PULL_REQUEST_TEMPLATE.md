## What and why

<!-- What does this change do, and what problem does it solve? Link issues with "Fixes #123". -->

## How it was tested

<!-- CI checks formatting on Linux and builds and tests everything on FreeBSD 14.5 and 15.1 VMs. If you also tested locally, say how, e.g.:
     doas env WG_E2E=1 go test -count=1 ./internal/native/ and doas go test -count=1 -tags=e2e ./tests/e2e/... on FreeBSD 15.1 -->

## Checklist

- [ ] New behavior is covered by tests (a failing test first, then the fix)
- [ ] E2E tests create uniquely named interfaces, never touch existing ones, and clean up with `t.Cleanup`
- [ ] Where possible, tests check the result independently (`ifconfig`, `wg show`, `ping`) rather than only with the library itself
- [ ] No private or preshared keys are returned from read paths other than `Secrets`
- [ ] cgo code frees every C allocation and wipes key material
- [ ] Public API changes are documented (doc comments, README, examples) and listed in `CHANGELOG.md`
- [ ] `gofmt -l .` prints nothing
