#!/usr/bin/env python3
"""Generate the tool's RSA key pair (PEM) into ./keys.

Run once before first launch:  python scripts/gen_keys.py
The private key signs our service-token and deep-linking JWTs; the public key is
served at /jwks so the platform can verify them.
"""
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEYS_DIR = Path("keys")


def main() -> None:
    KEYS_DIR.mkdir(exist_ok=True)
    priv_path = KEYS_DIR / "private.pem"
    pub_path = KEYS_DIR / "public.pem"

    if priv_path.exists():
        print(f"{priv_path} already exists — refusing to overwrite. Delete it first to regenerate.")
        return

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    priv_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    print(f"Wrote {priv_path} and {pub_path}")


if __name__ == "__main__":
    main()
