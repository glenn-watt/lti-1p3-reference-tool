"""Deep Linking 2.0: return selected content back to the platform.

When the platform sends an LtiDeepLinkingRequest, the instructor picks content
in our UI; we then POST a SIGNED JWT (LtiDeepLinkingResponse) back to the
platform's return URL, carrying the chosen content items. The platform verifies
our signature against /jwks, so the response is minted with our private key.
"""
from __future__ import annotations

import time

import jwt as pyjwt

from config import Registration, ToolConfig
from lti import message as m
from lti.keys import ToolKeys
from lti.message import LtiLaunch


def build_deep_linking_response(
    launch: LtiLaunch,
    content_items: list[dict],
    registration: Registration,
    keys: ToolKeys,
) -> tuple[str, str]:
    """Return (return_url, signed_jwt) to auto-submit back to the platform."""
    settings = launch.deep_linking_settings or {}
    return_url = settings.get("deep_link_return_url")
    if not return_url:
        raise ValueError("No deep_link_return_url in deep linking settings.")

    now = int(time.time())
    payload = {
        "iss": registration.client_id,        # tool is the issuer of the response
        "aud": registration.issuer,           # audience is the platform
        "iat": now,
        "exp": now + 600,
        "nonce": pyjwt.utils.base64url_encode(str(now).encode()).decode(),
        m.MESSAGE_TYPE: m.MSG_DEEP_LINKING_RESPONSE,
        m.VERSION: m.LTI_VERSION,
        m.DEPLOYMENT_ID: launch.deployment_id,
        m.DL_CONTENT_ITEMS: content_items,
    }
    # Echo back the opaque `data` value if the platform sent one.
    if settings.get("data"):
        payload[m.DL_DATA] = settings["data"]

    signed = pyjwt.encode(payload, keys.private_pem, algorithm="RS256", headers={"kid": keys.kid})
    return return_url, signed


def ltiResourceLink(title: str, url: str) -> dict:
    """Helper to construct a simple ltiResourceLink content item."""
    return {"type": "ltiResourceLink", "title": title, "url": url}
