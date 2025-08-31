#!/usr/bin/env python3
"""
verify.py — Verify Kindred C2PA-style sidecar proof for an artifact.

Checks:
  1) Hard binding: sidecar's sha256 matches the file bytes.
  2) Signature: ES256 over canonicalized claim using public JWKS.
  3) (Optional) Ledger: prints a matching row if present.

Sidecar discovery order:
  --sidecar (explicit) >
  <asset>.c2pa (same folder) >
  <root>/manifests/<asset.name>.c2pa

JWKS discovery:
  --jwks (explicit) >
  <root>/keys/public/jwks.json

Root discovery:
  --root (explicit) > $KINDRED_ROOT > cwd

CLI usage (package):
  phi-verify path/to/file.png --root /path/to/workspace
CLI usage (standalone):
  python3 verify.py path/to/file.png --root /path/to/workspace
"""
from __future__ import annotations
import argparse, base64, json, os, sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

# ---------- helpers ----------

def resolve_root(cli_root: Optional[str]) -> Path:
    if cli_root:
        return Path(cli_root).expanduser().resolve()
    env = os.getenv("KINDRED_ROOT")
    if env:
        return Path(env).expanduser().resolve()
    return Path.cwd().resolve()

def read_json(p: Path) -> Any:
    return json.loads(p.read_text(encoding="utf-8"))

def canon(obj: Any) -> bytes:
    # must match stamper's canonicalization
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

def sha256_file(p: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()

def find_sidecar(asset: Path, root: Path, override: Optional[str]) -> Optional[Path]:
    if override:
        p = Path(override).expanduser().resolve()
        return p if p.exists() else None
    p1 = asset.with_suffix(asset.suffix + ".c2pa")
    if p1.exists():
        return p1
    p2 = (root / "manifests" / (asset.name + ".c2pa"))
    if p2.exists():
        return p2
    return None

def load_jwks(root: Path, jwks_path: Optional[str]) -> Dict[str, Any]:
    p = Path(jwks_path).expanduser().resolve() if jwks_path else (root / "keys" / "public" / "jwks.json")
    if not p.exists():
        raise FileNotFoundError(f"JWKS not found: {p}")
    return read_json(p)

def ec_public_key_from_jwk(jwk: Dict[str, Any]):
    # Expect {"kty":"EC","crv":"P-256","x": hex, "y": hex, "kid": role, ...}
    if jwk.get("kty") != "EC" or jwk.get("crv") not in ("P-256", "secp256r1"):
        raise ValueError("Unsupported JWK (need EC P-256)")
    x = int(jwk["x"], 16)
    y = int(jwk["y"], 16)
    nums = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())
    return nums.public_key()

def pick_jwk_for_role(jwks: Dict[str, Any], role: str) -> Dict[str, Any]:
    keys = jwks.get("keys", [])
    # Prefer kid==role, else first EC P-256
    for k in keys:
        if k.get("kid") == role:
            return k
    for k in keys:
        if k.get("kty") == "EC" and k.get("crv") in ("P-256", "secp256r1"):
            return k
    raise ValueError(f"No suitable EC P-256 key found in JWKS for role '{role}'")

def extract_uid(assertions: list) -> Optional[str]:
    for a in assertions:
        if a.get("label") == "kindred.uid":
            data = a.get("data", {})
            uid = data.get("uid")
            if uid:
                return uid
    return None

def ledger_lookup(ledger_path: Path, asset_path: Path, asset_sha: str) -> Optional[Dict[str, Any]]:
    if not ledger_path.exists():
        return None
    # scan from bottom (most recent) for speed
    lines = ledger_path.read_text(encoding="utf-8").splitlines()
    for line in reversed(lines):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if row.get("file") == str(asset_path):
            return row
        if row.get("asset_sha256") == asset_sha:
            return row
    return None

# ---------- verifier ----------

def verify(asset: Path, sidecar: Path, jwks: Dict[str, Any], ledger: Optional[Path]) -> Tuple[bool, str]:
    sc = read_json(sidecar)
    claim = sc.get("claim") or {}
    sig = sc.get("claim_signature") or {}
    # 1) hash binding
    expected = (claim.get("bindings") or {}).get("hard") or {}
    alg = expected.get("alg")
    value = expected.get("value")
    if alg != "sha256" or not value:
        return False, "[ERR] sidecar missing/invalid hard binding"
    actual = sha256_file(asset)
    if actual.lower() != str(value).lower():
        return False, "[MISS] asset hash does not match sidecar binding"

    # 2) signature
    role = ((sig.get("signer") or {}).get("role")) or "unknown"
    sig_alg = sig.get("alg")
    sig_b64 = sig.get("cose_signature")
    if sig_alg != "ES256" or not sig_b64:
        return False, "[ERR] sidecar missing ES256 signature"
    try:
        jwk = pick_jwk_for_role(jwks, role)
        pub = ec_public_key_from_jwk(jwk)
        pub.verify(base64.b64decode(sig_b64), canon(claim), ec.ECDSA(hashes.SHA256()))
    except Exception as e:
        return False, f"[MISS] signature verify failed: {e}"

    # 3) output formatting
    uid = extract_uid(claim.get("assertions", [])) or "(none)"
    signer_name = (sig.get("signer") or {}).get("name") or "(unknown)"

    print("[ok] verified")
    print(f" - asset:   {asset.name}")
    print(f" - sidecar: {sidecar.name}")
    print(f" - uid:     {uid}")
    print(f" - role:    {role}")
    print(f" - signer:  {signer_name}")
    print(f" - hash:    {actual}")

    # 4) ledger (optional)
    if ledger is not None and ledger.exists():
        row = ledger_lookup(ledger, asset.resolve(), actual)
        if row:
            ts = row.get("ts", "?")
            signer = row.get("signer", "?")
            ro = row.get("role", "?")
            print(f" - ledger:  found by path → signer={signer} role={ro} ts={ts}")
        else:
            print(" - ledger:  no matching row found")
    else:
        print(" - ledger:  (no ledger found; skipped)")

    return True, ""

# ---------- CLI ----------

def main():
    ap = argparse.ArgumentParser(description="Verify a Kindred-stamped artifact against its sidecar and public keys.")
    ap.add_argument("asset", help="path to the artifact to verify")
    ap.add_argument("--root", default=None, help="workspace root (keys/, manifests/, ledger.jsonl). Defaults to $KINDRED_ROOT or cwd")
    ap.add_argument("--sidecar", default=None, help="explicit sidecar path (optional)")
    ap.add_argument("--jwks", default=None, help="explicit JWKS path (optional; otherwise <root>/keys/public/jwks.json)")
    ap.add_argument("--ledger", default=None, help="explicit ledger path (optional; otherwise <root>/ledger.jsonl)")
    args = ap.parse_args()

    asset = Path(args.asset).expanduser().resolve()
    if not asset.exists():
        print(f"[ERR] asset not found: {asset}", file=sys.stderr); sys.exit(2)

    ROOT = resolve_root(args.root)
    sidecar = find_sidecar(asset, ROOT, args.sidecar)
    if not sidecar:
        print("[MISS] No sidecar found (try --sidecar or check manifests/)", file=sys.stderr); sys.exit(2)

    try:
        jwks = load_jwks(ROOT, args.jwks)
    except Exception as e:
        print(f"[ERR] {e}", file=sys.stderr); sys.exit(2)

    ledger_path = Path(args.ledger).expanduser().resolve() if args.ledger else (ROOT / "ledger.jsonl")

    ok, msg = verify(asset, sidecar, jwks, ledger_path if ledger_path.exists() else None)
    if not ok:
        print(msg, file=sys.stderr); sys.exit(1)

def cli():
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INTERRUPT]")
        sys.exit(130)

if __name__ == "__main__":
    cli()