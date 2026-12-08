# artex-public

Standalone, loopback-first control plane for ARTEX. Enforces loopback network defaults, signed scope manifests, proxy and HMAC request authentication, headless build discipline, and length-prefixed JSON-RPC 2.0 Unix Domain Socket (UDS) transport while keeping private execution kernels decoupled in separate repositories.

## Repository Layout

- cmd/artex/ — Application entrypoint and startup wiring
- guard/ — Signed manifest validation, immutable blocklists, IP/redirect checks, and unit tests
- plugin/ — Canonical JSON serialization, peer credential checks, UDS transport, WorkerProvider interface, and ContractDigest
- server/ — Loopback-first listener and headless vs. embedded UI build tags
- traffic/ — Ephemeral proxy credentials and replay-resistant HMAC ingest authentication
- scripts/ — Boundary/symbol/secret verification and UDS contract digest verification
- .githooks/ — Pre-commit boundary and contract check hook

## Quickstart

    git config core.hooksPath .githooks
    ./scripts/ci_boundary_check.sh
    python3 ./scripts/verify_uds_contract.py --go-const plugin/worker.go
    CGO_ENABLED=0 go test -tags headless ./...
    CGO_ENABLED=0 go build -tags headless -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /tmp/artex-headless ./cmd/artex
    rm -f /tmp/artex-headless
