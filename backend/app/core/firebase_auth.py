"""Cryptographic verification of Firebase Authentication RS256 ID tokens."""

import json
import time
from typing import Any, Dict, List

import httpx
import jwt
from fastapi import HTTPException, status

from .config import get_settings

FIREBASE_JWK_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
_JWK_CACHE: Dict[str, Any] = {"expires_at": 0.0, "keys": []}


def _fetch_firebase_jwks(force_refresh: bool = False) -> List[Dict[str, Any]]:
    now = time.time()
    if not force_refresh and _JWK_CACHE["keys"] and now < float(_JWK_CACHE["expires_at"]):
        return list(_JWK_CACHE["keys"])

    try:
        resp = httpx.get(FIREBASE_JWK_URL, timeout=8.0)
        resp.raise_for_status()
        payload = resp.json()
    except Exception as exc:
        if _JWK_CACHE["keys"]:
            return list(_JWK_CACHE["keys"])
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Unable to fetch Firebase public signing keys: {exc}",
        ) from exc

    keys = payload.get("keys")
    if not isinstance(keys, list) or not keys:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Firebase JWK endpoint returned no public keys.",
        )

    _JWK_CACHE["keys"] = keys
    _JWK_CACHE["expires_at"] = now + 300.0
    return list(keys)


def verify_firebase_id_token(id_token: str) -> Dict[str, Any]:
    """Verify Firebase ID token signature, issuer, audience, and subject."""
    if not id_token or len(id_token.strip()) < 20:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Firebase ID token.")

    token = id_token.strip()
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed Firebase ID token.") from exc

    kid = header.get("kid")
    alg = header.get("alg")
    if not kid or alg != "RS256":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Firebase ID token header or signing algorithm.",
        )

    keys = _fetch_firebase_jwks(force_refresh=False)
    matching = next((k for k in keys if k.get("kid") == kid), None)
    if not matching:
        keys = _fetch_firebase_jwks(force_refresh=True)
        matching = next((k for k in keys if k.get("kid") == kid), None)

    if not matching:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Firebase signing key ID not recognized.",
        )

    project_id = (get_settings().firebase_project_id or "apt-sentinel-thread").strip()
    expected_issuer = f"https://securetoken.google.com/{project_id}"

    try:
        public_key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(matching))
        claims = jwt.decode(
            token,
            key=public_key,
            algorithms=["RS256"],
            audience=project_id,
            issuer=expected_issuer,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Firebase ID token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Firebase ID token verification failed: {exc}",
        ) from exc

    sub = str(claims.get("sub") or "").strip()
    if not sub or len(sub) > 128:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Firebase subject claim.")

    return claims
