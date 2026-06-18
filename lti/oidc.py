"""Step 1 of the launch: OIDC third-party initiated login.

The platform sends the user's browser to our /login endpoint with `iss` (and
usually `login_hint`, `target_link_uri`, `lti_message_hint`). We answer by
redirecting the browser to the platform's authorization endpoint with a fresh
`state` (CSRF protection) and `nonce` (replay protection), both of which we
remember server-side so we can check them when the signed id_token comes back.
"""
from __future__ import annotations

import secrets
from urllib.parse import urlencode

from config import Registration, ToolConfig
from lti.store import TTLStore

# state/nonce only need to survive one browser round trip.
OIDC_TTL_SECONDS = 600


def initiate_login(
    params: dict,
    registration: Registration,
    store: TTLStore,
    tool: ToolConfig,
) -> tuple[str, str]:
    """Return (redirect_url, state). The caller sets `state` as a cookie too."""
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)

    # The launch we'll receive back must land somewhere; default to our launch
    # endpoint, but honour target_link_uri if the platform supplied one.
    target_link_uri = params.get("target_link_uri") or tool.launch_url

    store.set(
        f"oidc:{state}",
        {
            "nonce": nonce,
            "issuer": registration.issuer,
            "client_id": registration.client_id,
            "target_link_uri": target_link_uri,
        },
        OIDC_TTL_SECONDS,
    )

    auth_params = {
        "scope": "openid",
        "response_type": "id_token",
        "response_mode": "form_post",
        "prompt": "none",
        "client_id": registration.client_id,
        "redirect_uri": tool.launch_url,
        "state": state,
        "nonce": nonce,
        "login_hint": params.get("login_hint", ""),
    }
    # Pass lti_message_hint straight back if present (platform-opaque routing token).
    if params.get("lti_message_hint"):
        auth_params["lti_message_hint"] = params["lti_message_hint"]

    redirect_url = f"{registration.auth_login_url}?{urlencode(auth_params)}"
    return redirect_url, state
