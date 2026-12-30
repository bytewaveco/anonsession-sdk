"""Cryptographic JWKS verification tests covering ES256, RS256, ML-DSA-44, and ML-DSA-65."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
except ImportError:
    _mldsa = None  # type: ignore[assignment]

from anonsession import (
    AnonSessionError,
    AsyncJwksVerifier,
    JwksVerifier,
    base64url_encode,
    peek_unverified_jwt_claims,
)


def _int_to_b64u(n: int, length: int | None = None) -> str:
    size = length if length is not None else max(1, (n.bit_length() + 7) // 8)
    return base64url_encode(n.to_bytes(size, "big"))


def _make_jwt(header: dict[str, Any], payload: dict[str, Any], sign_fn: Any) -> str:
    h = base64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = base64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = base64url_encode(sign_fn(f"{h}.{p}".encode("ascii")))
    return f"{h}.{p}.{sig}"


def _make_es256_pair(kid: str) -> tuple[dict[str, Any], Any]:
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "alg": "ES256",
        "use": "sig",
        "x": _int_to_b64u(nums.x, 32),
        "y": _int_to_b64u(nums.y, 32),
    }

    def sign(msg: bytes) -> bytes:
        der = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    return jwk, sign


def _make_rs256_pair(kid: str) -> tuple[dict[str, Any], Any]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = priv.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "use": "sig",
        "n": _int_to_b64u(nums.n),
        "e": _int_to_b64u(nums.e),
    }

    def sign(msg: bytes) -> bytes:
        return priv.sign(msg, padding.PKCS1v15(), hashes.SHA256())

    return jwk, sign


def _make_mldsa44_pair(kid: str) -> tuple[dict[str, Any], Any]:
    assert _mldsa is not None
    priv = _mldsa.MLDSA44PrivateKey.generate()
    jwk = {
        "kty": "AKP",
        "kid": kid,
        "alg": "ML-DSA-44",
        "use": "sig",
        "pub": base64url_encode(priv.public_key().public_bytes_raw()),
    }
    return jwk, priv.sign


def _make_mldsa65_pair(kid: str) -> tuple[dict[str, Any], Any]:
    assert _mldsa is not None
    priv = _mldsa.MLDSA65PrivateKey.generate()
    jwk = {
        "kty": "AKP",
        "kid": kid,
        "alg": "ML-DSA-65",
        "use": "sig",
        "pub": base64url_encode(priv.public_key().public_bytes_raw()),
    }
    return jwk, priv.sign


def test_jwks_verifies_es256_rs256_mldsa44_mldsa65_and_rejects_tampering() -> None:
    es_jwk, es_sign = _make_es256_pair("kid_es")
    rs_jwk, rs_sign = _make_rs256_pair("kid_rs")
    keys = [es_jwk, rs_jwk]
    alg_cases: list[tuple[str, str, Any]] = [
        ("ES256", "kid_es", es_sign),
        ("RS256", "kid_rs", rs_sign),
    ]
    if _mldsa is not None:
        pq44_jwk, pq44_sign = _make_mldsa44_pair("kid_pq44")
        pq65_jwk, pq65_sign = _make_mldsa65_pair("kid_pq65")
        keys.extend([pq44_jwk, pq65_jwk])
        alg_cases.extend(
            [
                ("ML-DSA-44", "kid_pq44", pq44_sign),
                ("ML-DSA-65", "kid_pq65", pq65_sign),
            ]
        )

    jwks_doc = {"keys": keys}
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=jwks_doc))

    now = int(time.time())
    verifier = JwksVerifier(
        jwks_url="https://anon.mock/v1/projects/prj_1/.well-known/jwks.json",
        expected_issuer="https://anon.mock/v1/projects/prj_1",
        expected_audience="prj_1",
        http_client=httpx.Client(transport=transport),
    )

    base_claims = {
        "iss": "https://anon.mock/v1/projects/prj_1",
        "sub": "prn_01",
        "aud": "prj_1",
        "iat": now,
        "exp": now + 600,
        "jti": "tok_1",
        "anon": True,
        "sid": "rfs_1",
        "ctx": {"role": "guest"},
    }

    for alg, kid, signer in alg_cases:
        token = _make_jwt({"alg": alg, "kid": kid, "typ": "JWT"}, base_claims, signer)
        peek = peek_unverified_jwt_claims(token)
        assert peek is not None
        assert peek.anon is True
        assert peek.aud == "prj_1"

        claims = verifier.verify(token, require_anon=True, require_exp=True)
        assert claims["sub"] == "prn_01"

        # Tampering the payload must fail signature verification
        parts = token.split(".")
        tampered_payload = base64url_encode(
            json.dumps({**base_claims, "sub": "prn_attacker"}).encode("utf-8")
        )
        tampered = f"{parts[0]}.{tampered_payload}.{parts[2]}"
        with pytest.raises(AnonSessionError) as exc_info:
            verifier.verify(tampered, require_anon=True, require_exp=True)
        assert exc_info.value.code == "invalid_signature"

    # Algorithm confusion (alg mismatch with JWK) must be rejected before verification
    confused = _make_jwt({"alg": "RS256", "kid": "kid_es"}, base_claims, rs_sign)
    with pytest.raises(AnonSessionError) as exc_info:
        verifier.verify(confused)
    assert exc_info.value.code == "alg_mismatch"

    # Disallowed algorithm (none / HS256) must be rejected
    none_tok = _make_jwt({"alg": "none", "kid": "kid_es"}, base_claims, lambda _: b"sig")
    with pytest.raises(AnonSessionError) as exc_info:
        verifier.verify(none_tok)
    assert exc_info.value.code == "disallowed_alg"


async def test_async_jwks_stale_fallback_key_rotation_and_coalescing() -> None:
    es_jwk_1, es_sign_1 = _make_es256_pair("kid_1")
    rot_alg, rot_jwk_2, rot_sign_2 = (
        ("ML-DSA-44", *_make_mldsa44_pair("kid_2"))
        if _mldsa is not None
        else ("ES256", *_make_es256_pair("kid_2"))
    )

    state: dict[str, Any] = {"mode": "v1", "fetches": 0}

    async def handler(_req: httpx.Request) -> httpx.Response:
        state["fetches"] += 1
        await asyncio.sleep(0.02)
        if state["mode"] == "down":
            return httpx.Response(503, text="upstream down")
        if state["mode"] == "v2":
            return httpx.Response(200, json={"keys": [es_jwk_1, rot_jwk_2]})
        return httpx.Response(200, json={"keys": [es_jwk_1]})

    verifier = AsyncJwksVerifier(
        jwks_url="https://anon.mock/v1/projects/prj_1/.well-known/jwks.json",
        expected_audience="prj_1",
        cache_ttl_ms=50,
        max_stale_ms=60_000,
        kid_miss_cooldown_ms=30_000,
        failure_backoff_ms=30_000,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    now = int(time.time())
    claims_payload = {"sub": "prn_1", "aud": "prj_1", "exp": now + 600, "anon": True}
    tok1 = _make_jwt({"alg": "ES256", "kid": "kid_1"}, claims_payload, es_sign_1)
    tok2 = _make_jwt({"alg": rot_alg, "kid": "kid_2"}, claims_payload, rot_sign_2)

    # Concurrent verifies on cold cache coalesce into a single JWKS fetch
    c1, c2 = await asyncio.gather(verifier.verify(tok1), verifier.verify(tok1))
    assert c1["sub"] == "prn_1"
    assert c2["sub"] == "prn_1"
    assert state["fetches"] == 1

    # Concurrent verifies on unknown kid_2 join the active refresh instead of failing on cooldown
    state["mode"] = "v2"
    c3a, c3b = await asyncio.gather(verifier.verify(tok2), verifier.verify(tok2))
    assert c3a["sub"] == "prn_1"
    assert c3b["sub"] == "prn_1"
    assert state["fetches"] == 2

    # Upstream 503 after TTL expiry serves bounded stale keys AND backs off repeated failures
    state["mode"] = "down"
    await asyncio.sleep(0.06)
    c4 = await verifier.verify(tok2)
    c5 = await verifier.verify(tok2)
    c6 = await verifier.verify(tok2)
    assert c4["sub"] == "prn_1"
    assert c5["sub"] == "prn_1"
    assert c6["sub"] == "prn_1"
    assert state["fetches"] == 3
