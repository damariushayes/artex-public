# Contributing

1. Preserve strict separation between artex-public and private execution kernels or secrets.
2. Enable .githooks/pre-commit (git config core.hooksPath .githooks).
3. Verify ./scripts/ci_boundary_check.sh, ./scripts/verify_uds_contract.py, and CGO_ENABLED=0 go test -tags headless ./... pass before pushing to main.
