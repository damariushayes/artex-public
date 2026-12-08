# Security Policy

- Do not commit private kernel symbols, internal paths, credentials, tokens, or secrets into artex-public.
- Keep listeners bound to loopback unless an explicit policy opt-in is required and reviewed.
- Run ./scripts/ci_boundary_check.sh and python3 ./scripts/verify_uds_contract.py --go-const plugin/worker.go before committing or pushing.
