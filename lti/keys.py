"""The tool's own RSA key pair, and its public key serialized as a JWK Set.

The platform fetches our JWKS to verify two things we sign with our PRIVATE key:
  1. the client-assertion JWT we send to get service access tokens, and
  2. the Deep Linking response JWT.

We expose the matching PUBLIC key at /jwks. The `kid` is the RFC 7638 JWK
thumbprint so it is stable and derivable from the key itself.
"""
from __future__ import annotations

import base64
import hashlib
import json
from functools import cached_property
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def _b64url_uint(value: int) -> str:
    """Encode an unsigned integer as base64url, per JWK (RFC 7518) rules."""
    length = (value.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(value.to_bytes(length, "big")).rstrip(b"=").decode("ascii")


class ToolKeys:
    def __init__(self, private_key_file: str, public_key_file: str):
        self._private_path = Path(private_key_file)
        self._public_path = Path(public_key_file)
        if not self._private_path.exists():
            raise RuntimeError(
                f"Private key '{private_key_file}' not found. Run: python scripts/gen_keys.py"
            )

    @cached_property
    def private_key(self) -> rsa.RSAPrivateKey:
        data = self._private_path.read_bytes()
        return serialization.load_pem_private_key(data, password=None)

    @cached_property
    def public_key(self) -> rsa.RSAPublicKey:
        return self.private_key.public_key()

    @cached_property
    def private_pem(self) -> str:
        return self._private_path.read_text()

    @cached_property
    def jwk(self) -> dict:
        numbers = self.public_key.public_numbers()
        n = _b64url_uint(numbers.n)
        e = _b64url_uint(numbers.e)
        # RFC 7638: thumbprint is SHA-256 over the canonical JSON of the
        # required members, lexicographically ordered, no whitespace.
        canonical = json.dumps({"e": e, "kty": "RSA", "n": n}, separators=(",", ":"), sort_keys=True)
        kid = base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode("ascii")
        return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": n, "e": e}

    @property
    def kid(self) -> str:
        return self.jwk["kid"]

    def jwks(self) -> dict:
        """The public JWK Set served at /jwks."""
        return {"keys": [self.jwk]}
