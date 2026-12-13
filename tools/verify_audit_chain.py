"""Section 4.6: Tamper-evident hash-chain verifier for containment_audit.jsonl."""
import argparse
import hashlib
import json
import sys
from typing import Tuple

GENESIS_HASH = "0" * 64


def verify_audit_chain(path: str) -> Tuple[bool, int, str]:
    """Verify SHA-256 hash chain in containment_audit.jsonl. Returns (ok, count, message)."""
    prev = GENESIS_HASH
    count = 0
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, start=1):
                if not raw.strip():
                    continue
                try:
                    entry = json.loads(raw)
                except json.JSONDecodeError as exc:
                    return False, count, f"Line {lineno}: invalid JSON ({exc})"
                if entry.get("prev_hash") != prev:
                    return False, count, f"Line {lineno}: prev_hash mismatch (expected {prev[:12]}..., got {str(entry.get('prev_hash'))[:12]}...)"
                stored_hash = entry.get("entry_hash")
                body = {k: v for k, v in entry.items() if k != "entry_hash"}
                calc = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
                if stored_hash != calc:
                    return False, count, f"Line {lineno}: entry_hash tampered (expected {calc[:12]}..., got {str(stored_hash)[:12]}...)"
                prev = calc
                count += 1
    except FileNotFoundError:
        return False, 0, f"Audit log not found: {path}"
    return True, count, f"OK: verified {count} chained entries (head={prev[:12]}...)"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Verify hash-chained containment_audit.jsonl")
    p.add_argument("path", help="Path to containment_audit.jsonl")
    args = p.parse_args(argv)
    ok, count, msg = verify_audit_chain(args.path)
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
