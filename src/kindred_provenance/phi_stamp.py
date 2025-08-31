#!/usr/bin/env python3
"""
phi_stamp.py — Kindred C2PA-style stamper (sidecar-first)

• Signs an artifact and writes a JSON sidecar: <asset>.c2pa
• Appends a row to ledger.jsonl
• Embeds: kindred.uid, culture values, ethics, ingredients, lineage, training-use
• Hard-binding: claim.bindings.hard → c2pa.hash.data (sha256 of asset)
• Optional: pointer-embed UID inside PNG metadata BEFORE hashing (so hash matches)
• Sidecar placement: default /manifests, or --sidecar same (next to the asset), or custom dir

Compat: verified with kindred_ledger_verify.py style that expects:
  - claim.assertions[*].label includes:
      "kindred.uid", "kindred.culture.values", "c2pa.actions" (plus others when provided)
  - claim.bindings.hard = {"label":"c2pa.hash.data","alg":"sha256","value":"<hex>"}
  - claim_signature.cose_signature = base64(ECDSA-SHA256 over canonicalized claim JSON)
  - claim_signature.signer.name is useful display for humans

Usage examples:
  python3 src/kindred_provenance/phi_stamp.py art.png --role Weaver -V FIELD-COH,JOY-PHI --sidecar same
  python3 src/kindred_provenance/phi_stamp.py doc.pdf --role Auditor --ethics-json /tmp/eth.json
  python3 src/kindred_provenance/phi_stamp.py img.png --role Weaver --ingredient-json /tmp/ing.json
  python3 src/kindred_provenance/phi_stamp.py img.png --role Weaver --pointer-embed uid  # PNG: embed UID into metadata before hashing
"""
from __future__ import annotations
import argparse
import base64
import datetime as dt
import getpass
import hashlib
import json
import mimetypes
import os
import sys

from typing import Any, Dict, List, Optional
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

# ---------- Repo layout ----------
HERE = Path(__file__).resolve()
ROOT = HERE.parents[1] if HERE.name == "phi_stamp.py" else Path.cwd()
MANIFESTS_DIR = ROOT / "manifests"
KEYS_PRIV_DIR = ROOT / "keys" / "private"
POLICY_DIR = ROOT / "policy"
LEDGER_PATH = ROOT / "ledger.jsonl"

DEFAULT_VALUES = POLICY_DIR / "kindred_values.v1.json"   # optional, for nicer labels
DEFAULT_ETHICS = POLICY_DIR / "default_ethics.json"      # optional

# ---------- Helpers ----------

def resolve_root(cli_root: Optional[str]) -> Path:
    if cli_root: return Path(cli_root).expanduser().resolve()
    env = os.getenv("KINDRED_ROOT")
    if env: return Path(env).expanduser().resolve()
    return Path.cwd().resolve()

def now_iso_z() -> str:
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()

def canon(obj: Any) -> bytes:
    # Stable JSON for signing
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

def read_json(p: Path, *, missing_ok: bool = False) -> Optional[Any]:
    if not p:
        return None
    if not p.exists():
        if missing_ok:
            return None
        raise FileNotFoundError(f"JSON not found: {p}")
    with p.open("r", encoding="utf-8") as f:
        return json.load(f)

def write_json(p: Path, obj: Any):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(p)

def load_private_key(role: str):
    key_path = KEYS_PRIV_DIR / f"{role.lower()}.key"
    if not key_path.exists():
        raise FileNotFoundError(f"Private key for role '{role}' not found: {key_path}")
    pem = key_path.read_bytes()
    return serialization.load_pem_private_key(pem, password=None)

def sign_claim(priv, claim_obj: Dict[str, Any]) -> str:
    sig = priv.sign(canon(claim_obj), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode("ascii")

def split_csv(s: Optional[str]) -> List[str]:
    if not s:
        return []
    return [x.strip() for x in s.split(",") if x.strip()]

def build_uid(asset: Path, *, role: str, series: str, rev: str, scope: str, rand: Optional[str], ulid: Optional[str] = None) -> str:
    rnd = rand or os.urandom(4).hex()
    # entity kept as filename by default for readability
    parts = [
        f"role={role}",
        f"entity={asset.name}",
        f"series={series}",
        f"rev={rev}",
        f"rand={rnd}",
        f"scope={scope}",
    ]
    if ulid:
        parts.append(f"ulid={ulid}")
    return "KND:" + ";".join(parts)

def load_ingredients(paths: Optional[List[str]]) -> Optional[List[Dict[str, Any]]]:
    """
    Each provided JSON path may contain a single object or a list of objects.
    Optional keys per item:
      title, relationship, format, url, manifest_id,
      path (local file to hash), hash, alg (defaults to sha256),
      generator, vendor, version, prompt, notes, details
    If 'path' is present and exists, we compute sha256 and store as:
      {"alg": "sha256", "value": "<hex>"} under 'icv'.
    """
    if not paths:
        return None
    out: List[Dict[str, Any]] = []
    for p in paths:
        pth = Path(p)
        obj = read_json(pth)
        items = obj if isinstance(obj, list) else [obj]
        for it in items:
            it = dict(it)  # copy
            alg = it.get("alg", "sha256")
            file_for_hash = it.pop("path", None)
            if file_for_hash:
                f = Path(file_for_hash)
                if f.exists():
                    it["icv"] = {"alg": "sha256", "value": sha256_file(f)}
                    it.setdefault("format", it.get("format", "application/octet-stream"))
            if "hash" in it and "icv" not in it:
                it["icv"] = {"alg": alg, "value": it.pop("hash")}
            out.append(it)
    return out or None

def guess_mimetype(asset: Path) -> str:
    t, _ = mimetypes.guess_type(asset.name)
    return t or "application/octet-stream"

def embed_pointer_png(asset_path: Path, uid: str, manifest_uri: Optional[str] = None, manifest_sha: Optional[str] = None) -> bool:
    """
    Embed simple machine-readable pointers into PNG text chunks:
      - kindred.uid
      - (optional) kindred.manifest.uri
      - (optional) kindred.manifest.sha256
    Returns True if embedded, False if not a PNG or Pillow not available.
    """
    if asset_path.suffix.lower() != ".png":
        return False
    try:
        from PIL import Image, PngImagePlugin  # lazy import
    except Exception:
        print("[note] pointer-embed requested, but Pillow is not installed; skipping.", file=sys.stderr)
        return False

    im = Image.open(asset_path)
    meta = PngImagePlugin.PngInfo()
    # Keep existing simple text keys
    for k, v in (im.info or {}).items():
        if isinstance(v, str):
            try:
                meta.add_text(k, v)
            except Exception:
                pass
    # Add our keys
    meta.add_itxt("kindred.uid", uid, zip=False)
    if manifest_uri:
        meta.add_itxt("kindred.manifest.uri", manifest_uri, zip=False)
    if manifest_sha:
        meta.add_itxt("kindred.manifest.sha256", manifest_sha, zip=False)
    im.save(asset_path, pnginfo=meta)
    return True

# ---------- Main ----------

def main():
    ap = argparse.ArgumentParser(description="Stamp an artifact with Kindred C2PA-style sidecar and append to ledger.")
    ap.add_argument("--root", default=None, help="Workspace root containing keys/, policy/, manifests/, ledger.jsonl")
    ap.add_argument("asset", help="Path to the artifact (PNG/JPG/PDF/MD/etc.)")
    ap.add_argument("--role", default="Weaver", help="Signing role (Weaver/Scrollkeeper/Auditor/Council)")
    ap.add_argument("--signer-name", default=os.getenv("KINDRED_SIGNER_NAME") or "", help="Display name for signature (defaults to OS user if empty)")
    ap.add_argument("--software", default="KindredShell", help="Software identifier for c2pa.actions")
    ap.add_argument("-V", "--values", default="", help="Comma-separated culture value codes (e.g., FIELD-COH,JOY-PHI)")
    ap.add_argument("--ethics-json", default=None, help="Path to a JSON file overriding ethics assertion")
    ap.add_argument("--lineage-json", default=None, help="Path to a JSON file for lineage/authors/links")
    ap.add_argument("--ingredient-json", action="append", default=None, help="Path(s) to ingredient JSON (repeatable)")
    ap.add_argument("--training-use", default="restricted", help="Training-use policy value (default: restricted)")
    ap.add_argument("--uid", default=None, help="Override full UID string (otherwise auto-build)")
    ap.add_argument("--series", default="NA", help="UID series (default: NA)")
    ap.add_argument("--rev", default="001", help="UID revision (default: 001)")
    ap.add_argument("--rand", default=None, help="UID rand (8+ hex chars). If omitted, random is generated.")
    ap.add_argument("--scope", default="org.knd.harmonia", help="UID scope (default: org.knd.harmonia)")
    ap.add_argument("--ulid", default=None, help="Optional ULID to include in UID (display only)")
    ap.add_argument("--sidecar", default=None, help='Directory to write sidecar. Use "same" to place next to the asset. Default: repo /manifests')
    ap.add_argument("--pointer-embed", nargs="*", default=None, help='Embed on-asset pointer(s) BEFORE hashing. Values: uid (PNG only today).')
    ap.add_argument("--embed", default=None, help="Reserved for future true on-asset C2PA embedding. Use 'auto' to request; currently writes sidecar only.")
    args = ap.parse_args()

   # If --root is provided, update paths so helpers use the new root
    global ROOT, MANIFESTS_DIR, KEYS_PRIV_DIR, POLICY_DIR, LEDGER_PATH
    ROOT = resolve_root(args.root)
    MANIFESTS_DIR = ROOT / "manifests"
    KEYS_PRIV_DIR = ROOT / "keys" / "private"
    POLICY_DIR = ROOT / "policy"
    LEDGER_PATH = ROOT / "ledger.jsonl"
    asset_path = Path(args.asset).expanduser().resolve()
    if not asset_path.exists():
        print(f"[ERR] asset not found: {asset_path}", file=sys.stderr)
        sys.exit(2)

    # Sidecar placement
    if args.sidecar == "same":
        sidecar_dir = asset_path.parent
    elif args.sidecar:
        sidecar_dir = Path(args.sidecar).expanduser().resolve()
    else:
        sidecar_dir = MANIFESTS_DIR
    sidecar_dir.mkdir(parents=True, exist_ok=True)
    sidecar_path = sidecar_dir / (asset_path.name + ".c2pa")

    # Build UID string
    uid_str = args.uid or build_uid(
        asset_path,
        role=args.role,
        series=args.series,
        rev=args.rev,
        scope=args.scope,
        rand=args.rand,
        ulid=args.ulid,
    )

    # Optional: pointer-embed (PNG) BEFORE computing hash/signing
    if args.pointer_embed:
        if "uid" in [x.lower() for x in args.pointer_embed]:
            embed_pointer_png(asset_path, uid_str)
        # manifest_uri/sha not embedded here; would require two-pass (write sidecar then re-embed & restamp).

    # Compute hash of (possibly modified) asset
    asset_sha = sha256_file(asset_path)

    # Values (codes only; labels can be mapped later by consumers)
    value_codes = split_csv(args.values)
    values_data = {"codes": value_codes} if value_codes else {"codes": []}

    # Ethics
    ethics = {}
    if args.ethics_json:
        ethics = read_json(Path(args.ethics_json)) or {}
    else:
        # optional default ethics file (if present)
        default_eth = read_json(DEFAULT_ETHICS, missing_ok=True) or {}
        ethics.update(default_eth)

    # Ingredients (list)
    ingredients = load_ingredients(args.ingredient_json)

    # Lineage
    lineage = read_json(Path(args.lineage_json)) if args.lineage_json else None

    # c2pa.actions
    actions = [{
        "action": "c2pa.created",
        "software": args.software,
        "when": now_iso_z(),
    }]

    # Assertions list
    assertions: List[Dict[str, Any]] = []
    assertions.append({"label": "kindred.uid", "data": {"uid": uid_str}})
    assertions.append({"label": "kindred.culture.values", "data": values_data})
    assertions.append({"label": "c2pa.actions", "data": actions})
    if ethics:
        assertions.append({"label": "kindred.ethics", "data": ethics})
    if ingredients:
        assertions.append({"label": "c2pa.ingredient", "data": ingredients})
    # training-use policy (short CAWG style)
    assertions.append({"label": "cawg.training-use", "data": {"use": args.training_use}})  # e.g., restricted
    if lineage:
        assertions.append({"label": "kindred.lineage", "data": lineage})

    bindings = {
        "hard": {
            "label": "c2pa.hash.data",
            "alg": "sha256",
            "value": asset_sha,
        }
    }

    claim: Dict[str, Any] = {
        "title": asset_path.name,
        "ts": now_iso_z(),
        "asset": {
            "path": str(asset_path),
            "mimetype": guess_mimetype(asset_path),
        },
        "assertions": assertions,
        "bindings": bindings,
    }

    # Sign
    priv = load_private_key(args.role)
    signer_display = args.signer_name.strip() or getpass.getuser()
    claim_signature = {
        "alg": "ES256",
        "cose_signature": sign_claim(priv, claim),
        "signer": {"name": signer_display, "role": args.role},
    }

    sidecar = {
        "version": "1.0",
        "claim": claim,
        "claim_signature": claim_signature,
    }

    # Write sidecar
    write_json(sidecar_path, sidecar)

    # Append ledger row
    LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True)
    ledger_row = {
        "ts": now_iso_z(),
        "file": str(asset_path),
        "manifest": str(sidecar_path),
        "role": args.role,
        "signer": getpass.getuser(),
        "asset_sha256": asset_sha,
    }
    with LEDGER_PATH.open("a", encoding="utf-8") as lf:
        lf.write(json.dumps(ledger_row, ensure_ascii=False) + "\n")

    # UX notes
    if args.embed and args.embed.lower() == "auto":
        print("[note] --embed=auto not implemented yet; writing sidecar.")
    print(f"[ok] Stamped: {asset_path.name}")
    print(f"     Sidecar: {sidecar_path}")
    print(f"     Ledger:  {LEDGER_PATH}")

# ...existing code...

if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as e:
        print(f"[ERR] {e}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("\n[INTERRUPT]")
        sys.exit(130)
# ...existing code...
    