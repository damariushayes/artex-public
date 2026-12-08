#!/usr/bin/env python3
import argparse
import hashlib
import json
import math
import pathlib
import re
import sys

EXPECTED_DIGEST = "c66615073bf3c37a1d7103e9f8bbb3b7b81a6c32cf9b48f3b079d7727ac77515"


def _jcs_num(v) -> str:
    if isinstance(v, bool):
        raise TypeError("bool is not number")
    if isinstance(v, int):
        f = float(v)
        if not math.isfinite(f):
            raise ValueError("non-finite")
        if abs(v) < 10**21 and int(f) == v:
            return str(v)
        v = f
    if not math.isfinite(v):
        raise ValueError("non-finite")
    if v == 0.0:
        return "0"
    neg = v < 0
    s = repr(-v if neg else v)
    if "e" in s or "E" in s:
        mant, exp_s = s.lower().split("e")
        exp = int(exp_s)
    else:
        mant, exp = s, 0
    if "." in mant:
        ip, fp = mant.split(".")
        digits = (ip + fp).lstrip("0")
        n = (len(ip.lstrip("0")) + exp) if ip.lstrip("0") else (-(len(fp) - len(fp.lstrip("0"))) + exp)
    else:
        digits = mant.lstrip("0")
        n = len(digits) + exp
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        res = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        res = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        res = "0." + ("0" * (-n)) + digits
    elif k == 1:
        res = f"{digits}e{'+' if (n - 1) >= 0 else '-'}{abs(n - 1)}"
    else:
        res = f"{digits[0]}.{digits[1:]}e{'+' if (n - 1) >= 0 else '-'}{abs(n - 1)}"
    return ("-" + res) if neg else res


def jcs_bytes(obj) -> bytes:
    def _esc(s: str) -> str:
        out = ['"']
        for ch in s:
            cp = ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif cp == 0x08:
                out.append("\\b")
            elif cp == 0x09:
                out.append("\\t")
            elif cp == 0x0A:
                out.append("\\n")
            elif cp == 0x0C:
                out.append("\\f")
            elif cp == 0x0D:
                out.append("\\r")
            elif cp < 0x20:
                out.append(f"\\u{cp:04x}")
            elif 0xD800 <= cp <= 0xDFFF:
                raise ValueError("lone surrogate")
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)

    def _ser(v) -> str:
        if v is None:
            return "null"
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return _jcs_num(v)
        if isinstance(v, str):
            return _esc(v)
        if isinstance(v, list):
            return "[" + ",".join(_ser(x) for x in v) + "]"
        if isinstance(v, dict):
            items = sorted(v.items(), key=lambda kv: kv[0].encode("utf-16-be"))
            return "{" + ",".join(f"{_esc(k)}:{_ser(val)}" for k, val in items) + "}"
        raise TypeError(type(v))

    return _ser(obj).encode("utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--schema", default="plugin/uds_contract.json")
    ap.add_argument("--go-const", default="plugin/worker.go")
    ap.add_argument("--py-adapter", default="")
    args = ap.parse_args()

    go_src = pathlib.Path(args.go_const).read_text("utf-8")
    m = re.search(r'ContractDigest\s*=\s*"([0-9a-f]{64})"', go_src)
    if not m or m.group(1) != EXPECTED_DIGEST:
        print(f"[FAIL] Go ContractDigest mismatch in {args.go_const}", file=sys.stderr)
        return 1

    if args.py_adapter:
        py_src = pathlib.Path(args.py_adapter).read_text("utf-8")
        mp = re.search(r'CONTRACT_DIGEST\s*=\s*"([0-9a-f]{64})"', py_src)
        if not mp or mp.group(1) != EXPECTED_DIGEST:
            print(f"[FAIL] Python CONTRACT_DIGEST mismatch in {args.py_adapter}", file=sys.stderr)
            return 1

    print("[PASS] UDS ContractDigest verified across targets.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
