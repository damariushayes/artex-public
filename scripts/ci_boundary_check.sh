#!/usr/bin/env bash
set -euo pipefail

ERRORS=0
fail() { echo "[FAIL] $1" >&2; ERRORS=$((ERRORS + 1)); }

echo "=== [1/4] Private Symbol & Socket Boundary Scan ==="
FORBIDDEN_PRIVATE=(
  "GotchaKineticEngine"
  "GotchaPayloadSigner"
  "pure_adversarial_kernel"
  "adversarial_kernel"
  "pure_supervisor"
  "pure_receiver"
  "apsa_governor"
  "aflak_bridge"
  "DualGraphLedger"
  "RETROGRADE_PLAN"
  "STEERING_VECTOR"
  "ESCALATION_PAYLOAD"
  "/tmp/hermes_"
  "kern.memorystatus_level"
  "com.hermes."
  "artex-kernel-bridge"
)
for pat in "${FORBIDDEN_PRIVATE[@]}"; do
  if grep -rnF --exclude-dir=.git --exclude-dir=.githooks --exclude-dir=.git --exclude-dir=.githookshooks --exclude="ci_boundary_check.sh" "$pat" . >/dev/null 2>&1; then
    fail "Forbidden private reference in artex-public: '$pat'"
  fi
done

echo "=== [2/4] Vulnerability & Backdoor String Audit ==="
FORBIDDEN_VULNS=(
  "artex-pace:artex-pace"
  "tomicdd/artex"
  "congdonglinux/artex"
  "verifyCaptcha"
  "3aC1db3gGU08O4UHbAt4J"
  "0.0.0.0:8787"
  "0.0.0.0:8788"
  '"8787:8787"'
  "Access-Control-Allow-Origin: *"
)
for pat in "${FORBIDDEN_VULNS[@]}"; do
  if grep -rnF --exclude-dir=.git --exclude-dir=.githooks --exclude-dir=.git --exclude-dir=.githookshooks --exclude="*_test.go" --exclude="ci_boundary_check.sh" "$pat" . >/dev/null 2>&1; then
    fail "Forbidden vulnerability/backdoor string: '$pat'"
  fi
done

echo "=== [3/4] Headless Binary Build & Symbol Audit ==="
TMP_BIN="$(mktemp)"
trap 'rm -f "$TMP_BIN"' EXIT
CGO_ENABLED=0 go build -tags headless -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$TMP_BIN" ./cmd/artex
if go tool nm "$TMP_BIN" 2>/dev/null | grep -E 'verifyCaptcha|GotchaKineticEngine' >/dev/null 2>&1; then
  fail "Forbidden symbol found in compiled headless binary"
fi

echo "=== [4/4] High-Entropy Secret & Credential Pattern Scan ==="
SECRET_REGEX='(sk-ant-api03-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|postgres://[^$][^:]+:[^@]+@|wfx-ci-)'
if grep -rnE --exclude-dir=.git --exclude-dir=.githooks --exclude-dir=.git --exclude-dir=.githookshooks --exclude="*_test.go" --exclude="go.sum" --exclude="ci_boundary_check.sh" "$SECRET_REGEX" . >/dev/null 2>&1; then
  fail "Potential hardcoded secret or credential pattern detected"
fi

if [ "$ERRORS" -gt 0 ]; then
  echo "BOUNDARY CHECK FAILED: $ERRORS violation(s)" >&2
  exit 1
fi
echo "[PHASE 4 BOUNDARY GATE PASSED] artex-public clean & headless binary verified."
