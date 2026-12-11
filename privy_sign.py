# SPDX-License-Identifier: MIT
"""Privy authorization signatures (P-256), implemented from the Privy docs.

Spec used (docs.privy.io, "Sign requests" / direct implementation):
  payload = {version: 1, method, url (no trailing slash), body, headers}
  headers = the privy-* headers alone: privy-app-id (required),
            privy-idempotency-key / privy-request-expiry (when sent)
  canonical JSON (RFC 8785) -> ECDSA P-256 over SHA-256 -> DER -> base64
  Private keys: base64 PKCS#8 DER (optionally prefixed "wallet-auth:").
  Public keys for a key quorum: base64 DER (SubjectPublicKeyInfo).
"""
import base64
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PRIVY_API = "https://api.privy.io"


def canonical_json(obj) -> bytes:
    """RFC 8785 canonical JSON for the value types Privy payloads use
    (objects, arrays, strings, integers, booleans, null). Floats are refused
    because RFC 8785 number formatting is not reproduced here."""
    def check(o):
        if isinstance(o, float):
            raise ValueError("floats are not allowed in a signed payload")
        if isinstance(o, dict):
            for v in o.values():
                check(v)
        elif isinstance(o, list):
            for v in o:
                check(v)
    check(obj)
    # Keys here are ASCII, so code-point order == UTF-16 order (RFC 8785).
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def build_payload(method: str, url: str, body: dict, headers: dict) -> dict:
    privy_headers = {k.lower(): v for k, v in headers.items()
                     if k.lower().startswith("privy-")
                     and k.lower() != "privy-authorization-signature"}
    return {"version": 1, "method": method.upper(), "url": url.rstrip("/"),
            "body": body, "headers": privy_headers}


def load_private_key_pem(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def public_key_b64_der(private_key) -> str:
    der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def sign_payload(payload: dict, private_key) -> str:
    sig_der = private_key.sign(canonical_json(payload), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig_der).decode()
