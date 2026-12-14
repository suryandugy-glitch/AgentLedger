import base64
import binascii
import json
import os
import time
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def load_signing_key(encoded_key: str | None = None) -> Ed25519PrivateKey:
    value = encoded_key or os.getenv("AGENTLEDGER_SIGNING_KEY")
    if not value:
        return Ed25519PrivateKey.generate()
    raw = _unb64(value)
    if len(raw) != 32:
        raise ValueError("AGENTLEDGER_SIGNING_KEY must be a base64url-encoded 32-byte Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_key_b64(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64(raw)


def issue_passport(private_key: Ed25519PrivateKey, claims: dict[str, Any]) -> str:
    header = {"alg": "EdDSA", "typ": "AGP"}
    body = f"{_b64(_json_bytes(header))}.{_b64(_json_bytes(claims))}"
    return f"{body}.{_b64(private_key.sign(body.encode()))}"


def verify_passport(private_key: Ed25519PrivateKey, token: str) -> dict[str, Any]:
    try:
        header_part, claims_part, signature_part = token.split(".")
        body = f"{header_part}.{claims_part}"
        private_key.public_key().verify(_unb64(signature_part), body.encode())
        header = json.loads(_unb64(header_part))
        claims = json.loads(_unb64(claims_part))
        if header != {"alg": "EdDSA", "typ": "AGP"}:
            raise ValueError("unsupported passport header")
        if not isinstance(claims, dict) or int(claims.get("exp", 0)) <= int(time.time()):
            raise ValueError("passport has expired")
        if claims.get("iss") != "agentledger" or not claims.get("sub") or not claims.get("jti"):
            raise ValueError("passport is missing identity claims")
        for field in ("permitted_tools", "data_scopes"):
            values = claims.get(field)
            if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                raise ValueError(f"passport has invalid {field}")
        return claims
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, binascii.Error, json.JSONDecodeError, InvalidSignature) as exc:
        raise ValueError("invalid or expired agent passport") from exc


def new_passport_id() -> str:
    return str(uuid4())
