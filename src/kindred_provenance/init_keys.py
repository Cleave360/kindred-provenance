#!/usr/bin/env python3
import argparse, os, pathlib
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", default="Weaver")
    ap.add_argument("--out", default="keys")
    args = ap.parse_args()

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    priv = ed25519.Ed25519PrivateKey.generate()
    pub  = priv.public_key()

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    (out / f"{args.role}_ed25519_private.pem").write_bytes(priv_pem)
    (out / f"{args.role}_ed25519_public.pem").write_bytes(pub_pem)

    print(f"[OK] wrote {out}/{args.role}_ed25519_private.pem and ..._public.pem")

if __name__ == "__main__":
    main()

