"""Get a scoped OAuth2 access token to call AGS / NRPS.

LTI service calls are server-to-server and authenticated with the JWT-bearer
client-credentials grant: WE mint a short-lived JWT signed with our private key
(the platform verifies it against our /jwks), and POST it to the platform's token
endpoint asking for specific scopes. We cache the returned token per scope set.
"""
from __future__ import annotations

import secrets
import time

import jwt as pyjwt
import requests

from config import Registration
from lti.keys import ToolKeys

# Module-level cache: (client_id, scope_key) -> (access_token, expires_at_epoch)
_token_cache: dict[tuple[str, str], tuple[str, float]] = {}

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def get_access_token(
    registration: Registration,
    scopes: list[str],
    keys: ToolKeys,
) -> str:
    scope_key = " ".join(sorted(scopes))
    cache_key = (registration.client_id, scope_key)

    cached = _token_cache.get(cache_key)
    if cached and cached[1] - 30 > time.time():  # 30s safety margin
        return cached[0]

    now = int(time.time())
    assertion = pyjwt.encode(
        {
            "iss": registration.client_id,
            "sub": registration.client_id,
            "aud": registration.audience,
            "iat": now,
            "exp": now + 60,
            "jti": secrets.token_urlsafe(16),
        },
        keys.private_pem,
        algorithm="RS256",
        headers={"kid": keys.kid},
    )

    resp = requests.post(
        registration.auth_token_url,
        data={
            "grant_type": "client_credentials",
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": assertion,
            "scope": " ".join(scopes),
        },
        timeout=15,
    )
    resp.raise_for_status()
    body = resp.json()

    token = body["access_token"]
    expires_at = time.time() + int(body.get("expires_in", 3600))
    _token_cache[cache_key] = (token, expires_at)
    return token
