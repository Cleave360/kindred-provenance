#!/usr/bin/env python3
import argparse, json, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAMP = ROOT / "tools" / "phi_stamp.py"
EXTRACTOR = ROOT / "tools" / "ingredients_from_image.py"

def load_json(p: Path):
    if not p or not p.exists(): return None
    return json.loads(p.read_text(encoding="utf-8"))

def scrape_embedded(asset: Path):
    if not EXTRACTOR.exists(): return None
    try:
        out = subprocess.run(
            ["python3", str(EXTRACTOR), str(asset)],
            capture_output=True, text=True, check=True
        )
        data = json.loads(out.stdout.strip() or "[]")
        return data if isinstance(data, list) and data else None
    except Exception:
        return None

def build_ingredients(asset: Path, dir_default: Path):
    # 1) explicit per-file override
    per_file = asset.with_suffix(".ingredients.json")
    if per_file.exists():
        return load_json(per_file)
    # 2) embedded metadata (Stable Diffusion / ComfyUI, etc.)
    embedded = scrape_embedded(asset)
    if embedded:
        return embedded
    # 3) per-file prompt → make a one-off ingredient
    prompt = asset.with_suffix(".prompt.txt")
    if prompt.exists():
        return [{
            "relationship": "tool",
            "title": "DALL·E 3",
            "vendor": "OpenAI",
            "version": "3",
            "format": "application/vnd.model",
            "prompt": prompt.read_text(encoding="utf-8").strip(),
            "path": str(prompt)
        }]
    # 4) directory default
    if dir_default and dir_default.exists():
        return load_json(dir_default)
    # 5) nothing
    return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".", help="folder to scan")
    ap.add_argument("--glob", default="*.png", help="glob pattern, supports ** for recursion")
    ap.add_argument("--role", default="Weaver")
    ap.add_argument("--software", default="KindredShell")
    ap.add_argument("-V", "--values", default="FIELD-COH", help="comma-separated codes")
    ap.add_argument("--sidecar", default="same", help='same|manifests|/path/to/dir')
    ap.add_argument("--default-ingredients", default="_ingredients.json", help="dir-wide defaults file")
    ap.add_argument("--dry-run", action="store_true", help="print commands, do not stamp")
    args = ap.parse_args()

    base = Path(args.dir).resolve()
    dflt = (base / args.default_ingredients) if args.default_ingredients else None
    values = ",".join([v.strip() for v in args.values.split(",") if v.strip()])

    # support multiple comma-separated patterns and ** recursion
    patterns = [p.strip() for p in args.glob.split(",") if p.strip()]
    files = []
    for pat in patterns:
        files += list(base.glob(pat))

    count = 0
    for asset in sorted(files):
        if asset.suffix.lower() in {".json", ".txt", ".c2pa"}:
            continue

        ingredients = build_ingredients(asset, dflt)

        # ✅ per-file sidecar placement:
        sidecar_dir = str(asset.parent) if args.sidecar == "same" else args.sidecar

        cmd = ["python3", str(STAMP), str(asset),
               "--role", args.role,
               "--software", args.software,
               "--sidecar", sidecar_dir]

        if values:
            cmd += ["-V", values]

        tmp = None
        if ingredients:
            tmp = asset.with_suffix(".auto.ingredients.json")
            tmp.write_text(json.dumps(ingredients, ensure_ascii=False, indent=2), encoding="utf-8")
            cmd += ["--ingredient-json", str(tmp)]

        print("→", " ".join(cmd))
        if not args.dry_run:
            subprocess.run(cmd, check=True)
            if tmp:
                try: tmp.unlink()
                except: pass
        count += 1

    print(f"[OK] processed {count} file(s)")

if __name__ == "__main__":
    main()