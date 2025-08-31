#!/usr/bin/env python3
"""
publish_kit.py — Export curated artifacts + sidecars + public ledger (and JWKS) to a public repo.

What it does:
  - Scans a source directory for assets using a glob (e.g., "**/*.[Pp][Nn][Gg]").
  - For each asset, finds its sidecar either:
      1) next to the asset as "<asset>.c2pa" (preferred), or
      2) in <root>/manifests as "<name>.c2pa".
  - Copies both into "<out-repo>/artifacts/".
  - Writes a sanitized "ledger.public.jsonl" (no absolute paths).
  - Copies public JWKS to "<out-repo>/keys/public/jwks.json" (unless --no-jwks).
  - Optionally copies extra files/folders you specify (README, LICENSE, etc).

Usage:
  python3 tools/publish_kit.py \
    --out-repo ../kindred-provenance-kit \
    --src images \
    --glob "**/*.[Pp][Nn][Gg]"

Options:
  --dry-run       : show what would be copied without writing
  --include PATH  : additional files/dirs to copy into the out repo (repeatable)
  --manifests DIR : override manifests dir (default: <root>/manifests)
  --ledger FILE   : override ledger path (default: <root>/ledger.jsonl)
  --no-jwks       : skip copying public JWKS
"""

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Optional, List, Dict

def root_dir() -> Path:
    # tools/publish_kit.py → repo root is parents[1]
    return Path(__file__).resolve().parents[1]

def eprint(*a, **k):
    print(*a, file=sys.stderr, **k)

def find_sidecar(asset: Path, manifests: Path) -> Optional[Path]:
    """Return sidecar path for asset, or None if not found."""
    p1 = asset.with_suffix(asset.suffix + ".c2pa")
    if p1.exists():
        return p1
    p2 = manifests / (asset.name + ".c2pa")
    if p2.exists():
        return p2
    return None

def copy_with_sidecar(asset: Path, manifests: Path, out_artifacts: Path, dry_run: bool=False) -> int:
    """Copy asset and its sidecar to out_artifacts. Return 1 if copied, 0 if skipped."""
    sc = find_sidecar(asset, manifests)
    if not sc:
        eprint(f"[SKIP] no sidecar for: {asset}")
        return 0
    out_artifacts.mkdir(parents=True, exist_ok=True)
    if dry_run:
        print(f"[DRY] copy {asset}  →  {out_artifacts / asset.name}")
        print(f"[DRY] copy {sc}  →  {out_artifacts / (asset.name + '.c2pa')}")
        return 1
    shutil.copy2(asset, out_artifacts / asset.name)
    shutil.copy2(sc, out_artifacts / (asset.name + ".c2pa"))
    return 1

def sanitize_ledger(src: Path, dst: Path, dry_run: bool=False):
    """Write a public ledger with only safe fields and basenames."""
    if not src.exists():
        eprint(f"[WARN] ledger not found: {src} (skipping)")
        return
    rows_out: List[Dict] = []
    for line in src.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        safe = {
            "ts": row.get("ts"),
            "role": row.get("role"),
            "signer": row.get("signer"),
            "asset_sha256": row.get("asset_sha256"),
            "file": Path(row.get("file", "")).name,
            "manifest": Path(row.get("manifest", "")).name,
        }
        rows_out.append(safe)
    text = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows_out) + ("\n" if rows_out else "")
    if dry_run:
        print(f"[DRY] write {dst} ({len(rows_out)} rows)")
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(text, encoding="utf-8")
    print(f"[OK] wrote {dst} ({len(rows_out)} rows)")

def copy_public_jwks(root: Path, out_repo: Path, dry_run: bool=False) -> bool:
    src = root / "keys" / "public" / "jwks.json"
    if not src.exists():
        eprint(f"[WARN] public JWKS not found: {src}")
        return False
    dst = out_repo / "keys" / "public" / "jwks.json"
    if dry_run:
        print(f"[DRY] copy {src}  →  {dst}")
        return True
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    print(f"[OK] copied public JWKS → {dst}")
    return True

def copy_extra(paths: List[str], out_repo: Path, dry_run: bool=False):
    for p in paths:
        src = Path(p).expanduser().resolve()
        dst = out_repo / src.name
        if not src.exists():
            eprint(f"[WARN] include missing: {src}")
            continue
        if dry_run:
            print(f"[DRY] copy {src}  →  {dst}")
            continue
        if src.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        print(f"[OK] copied include → {dst}")

def main():
    ap = argparse.ArgumentParser(description="Export artifacts + sidecars + public ledger to a kit repo.")
    ap.add_argument("--out-repo", default="../kindred-provenance-kit", help="target repo folder")
    ap.add_argument("--src", dest="src_dir", default="images", help="source folder to scan for assets")
    ap.add_argument("--glob", default="**/*.[Pp][Nn][Gg]", help="glob for assets to include")
    ap.add_argument("--manifests", default=None, help="manifests directory (default: <root>/manifests)")
    ap.add_argument("--ledger", default=None, help="ledger path (default: <root>/ledger.jsonl)")
    ap.add_argument("--include", action="append", default=[], help="extra file/dir to copy into out repo (repeatable)")
    ap.add_argument("--dry-run", action="store_true", help="print actions without writing")
    ap.add_argument("--no-jwks", dest="copy_jwks", action="store_false", help="do not copy public JWKS")
    ap.set_defaults(copy_jwks=True)
    args = ap.parse_args()

    ROOT = root_dir()
    src_dir = (ROOT / args.src_dir).resolve()
    manifests = (ROOT / "manifests").resolve() if args.manifests is None else Path(args.manifests).expanduser().resolve()
    ledger = (ROOT / "ledger.jsonl").resolve() if args.ledger is None else Path(args.ledger).expanduser().resolve()
    out_repo = (ROOT / args.out_repo).resolve()
    out_artifacts = out_repo / "artifacts"

    if not src_dir.exists():
        eprint(f"[ERR] source dir not found: {src_dir}")
        sys.exit(2)

    # Copy artifacts + sidecars
    count = 0
    for asset in sorted(src_dir.glob(args.glob)):
        if asset.is_file():
            count += copy_with_sidecar(asset, manifests, out_artifacts, dry_run=args.dry_run)

    # Sanitize ledger
    sanitize_ledger(ledger, out_repo / "ledger.public.jsonl", dry_run=args.dry_run)

    # Copy public JWKS
    if args.copy_jwks:
        copy_public_jwks(ROOT, out_repo, dry_run=args.dry_run)

    # Copy extra includes
    if args.include:
        copy_extra(args.include, out_repo, dry_run=args.dry_run)

    print(f"[OK] exported {count} artifact(s) to {out_artifacts}")
    if args.dry_run:
        print("[DRY] no files were written")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INTERRUPT]")
        sys.exit(130)