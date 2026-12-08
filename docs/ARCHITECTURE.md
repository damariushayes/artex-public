# Architecture Overview

artex-public provides a fail-closed control plane and UDS client without bundling private execution engines or hardware attestation internals.

## Core Controls

- Loopback-First Bindings: Defaults to loopback addresses (127.0.0.1); non-loopback exposure requires explicit opt-in policy flags.
- Headless Compilation: Supports -tags headless with -trimpath, -buildvcs=false, and stripped symbol flags.
- Scope and Request Integrity: Validates signed scope manifests, enforces immutable restricted target rules, checks resolved IPs/redirects, and verifies proxy/HMAC credentials.
- UDS Wire Coupling: Communicates with external worker implementations over length-prefixed JSON-RPC 2.0 UDS frames with peer checks and pinned ContractDigest.
