.PHONY: build examples test test-race test-native test-e2e lint check clean

GO ?= go

build:
	$(GO) build ./...

examples:
	$(GO) build -o bin/ ./examples/...

test:
	$(GO) test ./...

# -race on FreeBSD needs ASLR disabled, otherwise the test binary silently
# runs nothing.
test-race:
	$(GO) test -race -exec "proccontrol -m aslr -s disable" ./...

# Native (ioctl level) tests; root on FreeBSD.
test-native:
	WG_E2E=1 $(GO) test -count=1 -v ./internal/native/

# End-to-end tests including real traffic; root on FreeBSD.
test-e2e:
	$(GO) test -count=1 -v -tags=e2e ./tests/e2e/...

lint:
	golangci-lint run

check:
	@test -z "$$(gofmt -l .)" || { echo "not gofmt-formatted:"; gofmt -l .; exit 1; }
	$(GO) vet ./...

clean:
	rm -rf bin/
