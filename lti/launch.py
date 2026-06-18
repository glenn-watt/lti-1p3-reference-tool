"""Step 2 of the launch: validate the signed id_token the platform POSTs back.

This is the security-critical core. Order matters:
  1. Recover our server-side OIDC session via `state` (and confirm CSRF cookie).
  2. Read the JWT header, fetch the platform's public key by `kid` from its JWKS.
  3. Verify the RS256 signature and the standard JWT claims (iss/aud/exp/iat).
  4. Verify the `nonce` matches what we issued and consume it (one-time use).
  5. Verify the LTI-specific claims (version, message_type, deployment_id).

We hand JWKS fetching to PyJWT's PyJWKClient (it fetches, caches, and selects by
kid). Note the rotation gotcha: platforms like Canvas rotate signing keys, so we
keep the cache lifespan short and always look up by the kid in the token header
rather than trusting a long-cached document.
"""
from __future__ import annotations

import time

import jwt
from jwt import PyJWKClient

from config import Registration, ToolConfig
from lti import message as m
from lti.store import TTLStore


class LaunchError(Exception):
    pass


class MissingStateCookie(LaunchError):
    """Raised when the CSRF cookie is absent — triggers the cookie-check page."""


# Cache JWKS clients per platform so we reuse connection + key cache.
_jwk_clients: dict[str, PyJWKClient] = {}


def _jwk_client(key_set_url: str) -> PyJWKClient:
    client = _jwk_clients.get(key_set_url)
    if client is None:
        # lifespan keeps the JWKS cache short so key rotation is picked up.
        client = PyJWKClient(key_set_url, cache_keys=True, lifespan=300)
        _jwk_clients[key_set_url] = client
    return client


def validate_launch(
    id_token: str,
    state: str,
    cookie_state: str | None,
    registration: Registration,
    store: TTLStore,
    tool: ToolConfig,
) -> dict:
    if not id_token or not state:
        raise LaunchError("Missing id_token or state in launch request.")

    # 1a. CSRF: the state in the form must match the state we set as a cookie.
    if cookie_state is None:
        # Browser refused our first-party cookie inside the iframe. The route
        # handler will render the cookie-check page to recover. In dev mode we
        # fall through and rely on the server-side state lookup alone.
        if not tool.dev_mode:
            raise MissingStateCookie("State cookie not present (third-party cookie blocking).")
    elif cookie_state != state:
        raise LaunchError("State cookie does not match form state (possible CSRF).")

    # 1b. Recover the server-side session keyed by state.
    session = store.pop(f"oidc:{state}")
    if not session:
        raise LaunchError("Unknown or expired state — login session not found.")
    if session["issuer"] != registration.issuer:
        raise LaunchError("State issuer mismatch.")

    # 2 + 3. Fetch the platform's signing key by kid and verify signature/claims.
    try:
        signing_key = _jwk_client(registration.key_set_url).get_signing_key_from_jwt(id_token)
    except Exception as exc:  # noqa: BLE001 — surface JWKS/kid failures clearly
        raise LaunchError(f"Could not resolve platform signing key: {exc}") from exc

    try:
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=registration.client_id,
            issuer=registration.issuer,
            options={"require": ["exp", "iat", "aud", "iss"]},
            leeway=60,  # tolerate small clock skew between platform and tool
        )
    except jwt.InvalidTokenError as exc:
        raise LaunchError(f"id_token validation failed: {exc}") from exc

    # When aud is an array, azp (authorized party) must name our client_id.
    aud = claims.get("aud")
    if isinstance(aud, list) and len(aud) > 1:
        if claims.get("azp") != registration.client_id:
            raise LaunchError("azp does not match client_id for multi-audience token.")

    # 4. nonce: must match what we issued, and be usable only once.
    expected_nonce = session["nonce"]
    if claims.get("nonce") != expected_nonce:
        raise LaunchError("nonce mismatch (possible replay).")

    # 5. LTI-specific claims.
    if claims.get(m.VERSION) != m.LTI_VERSION:
        raise LaunchError(f"Unsupported LTI version: {claims.get(m.VERSION)!r}")
    if not claims.get(m.MESSAGE_TYPE):
        raise LaunchError("Missing message_type claim.")
    deployment_id = claims.get(m.DEPLOYMENT_ID)
    if registration.deployment_ids and deployment_id not in registration.deployment_ids:
        raise LaunchError(f"Unregistered deployment_id: {deployment_id!r}")

    return claims
