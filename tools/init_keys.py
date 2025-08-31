#!/usr/bin/env python3
"""
init_keys.py — create ES256 keys per role and a public JWKS

Usage:
  python3 tools/init_keys.py --root /path/to/workspace
  python3 tools/init_keys.py --root /path/to/workspace --roles Weaver,Scrollkeeper --force
"""
from __future__ import annotations
import argparse, json, os
from pathlib import Path
from typing import List

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

def resolve_root(cli_root: str | None) -> Path:
    if cli_root: return Path(cli_root).expanduser().resolve()
    env = os.getenv("KINDRED_ROOT")
    if env: return Path(env).expanduser().resolve()
    return Path.cwd().resolve()

def make_key(role: str) -> bytes:
    priv = ec.generate_private_key(ec.SECP256R1())
    return priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    )

def jwk_from_private(pem_bytes: bytes, kid: str) -> dict:
    priv = serialization.load_pem_private_key(pem_bytes, password=None)
    pub = priv.public_key().public_numbers()
    return {
        "kty": "EC", "crv": "P-256",
        "x": pub.x.to_bytes(32, "big").hex(),
        "y": pub.y.to_bytes(32, "big").hex(),
        "kid": kid, "use": "sig", "alg": "ES256"
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None, help="workspace root (keys/, policy/, ...)")
    ap.add_argument("--roles", default="Weaver,Scrollkeeper,Auditor,Council",
                    help="comma-separated roles to generate")
    ap.add_argument("--force", action="store_true", help="overwrite existing private keys")
    args = ap.parse_args()

    ROOT = resolve_root(args.root)
    priv_dir = ROOT / "keys" / "private"
    pub_dir  = ROOT / "keys" / "public"
    priv_dir.mkdir(parents=True, exist_ok=True)
    pub_dir.mkdir(parents=True, exist_ok=True)

    roles: List[str] = [r.strip() for r in args.roles.split(",") if r.strip()]
    jwks = {"keys": []}
    for role in roles:
        key_path = priv_dir / f"{role.lower()}.key"
        if key_path.exists() and not args.force:
            pem = key_path.read_bytes()
        else:
            pem = make_key(role)
            key_path.write_bytes(pem)
        jwks["keys"].append(jwk_from_private(pem, kid=role))

    (pub_dir / "jwks.json").write_text(json.dumps(jwks, indent=2), encoding="utf-8")
    print(f"[ok] roles: {', '.join(roles)}")
    print(f"[ok] private keys → {priv_dir}")
    print(f"[ok] JWKS → {pub_dir / 'jwks.json'}")

if __name__ == "__main__":
    main()
