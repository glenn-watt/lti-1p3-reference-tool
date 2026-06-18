"""Application configuration and the platform registration registry.

A *registration* is everything the tool needs to know about one platform (LMS):
the credentials and endpoints exchanged out-of-band when the tool was registered.
Registrations are data, not code, so they live in a JSON file and are loaded here.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _env(key: str, default: str | None = None) -> str:
    val = os.getenv(key, default)
    if val is None:
        raise RuntimeError(f"Missing required environment variable: {key}")
    return val


@dataclass(frozen=True)
class ToolConfig:
    base_url: str
    secret_key: str
    private_key_file: str
    public_key_file: str
    registrations_file: str
    dev_mode: bool

    # Derived endpoint URLs the platform was given at registration time.
    @property
    def login_url(self) -> str:
        return f"{self.base_url}/login"

    @property
    def launch_url(self) -> str:
        # This is the tool's redirect_uri / target_link_uri.
        return f"{self.base_url}/launch"

    @property
    def jwks_url(self) -> str:
        return f"{self.base_url}/jwks"

    @property
    def deep_link_return_action(self) -> str:
        return f"{self.base_url}/deep-link"


@dataclass(frozen=True)
class Registration:
    """One platform the tool trusts."""
    client_id: str
    issuer: str
    auth_login_url: str   # OIDC authorization_endpoint (where we redirect on login)
    auth_token_url: str   # OAuth2 token endpoint (for service access tokens)
    key_set_url: str      # platform JWKS (to verify the id_token signature)
    deployment_ids: list[str] = field(default_factory=list)
    token_audience: str | None = None  # defaults to auth_token_url if unset

    @property
    def audience(self) -> str:
        return self.token_audience or self.auth_token_url


def load_tool_config() -> ToolConfig:
    return ToolConfig(
        base_url=_env("TOOL_BASE_URL").rstrip("/"),
        secret_key=_env("FLASK_SECRET_KEY"),
        private_key_file=_env("TOOL_PRIVATE_KEY_FILE", "keys/private.pem"),
        public_key_file=_env("TOOL_PUBLIC_KEY_FILE", "keys/public.pem"),
        registrations_file=_env("REGISTRATIONS_FILE", "registrations.json"),
        dev_mode=_env("LTI_DEV_MODE", "false").lower() == "true",
    )


def load_registrations(path: str) -> list[Registration]:
    p = Path(path)
    if not p.exists():
        raise RuntimeError(
            f"Registrations file '{path}' not found. "
            f"Copy registrations.example.json to {path} and fill in your platform's values."
        )
    raw = json.loads(p.read_text())
    regs: list[Registration] = []
    for entry in raw:
        # Skip the "// note" documentation keys in the example file.
        clean = {k: v for k, v in entry.items() if not k.startswith("//")}
        regs.append(Registration(**clean))
    return regs


class Registry:
    """Lookup of registrations by (issuer, client_id).

    A single issuer can host multiple client_ids, so the login request may carry
    a client_id to disambiguate. When it doesn't and only one registration exists
    for the issuer, we use that.
    """

    def __init__(self, registrations: list[Registration]):
        self._by_issuer: dict[str, list[Registration]] = {}
        for r in registrations:
            self._by_issuer.setdefault(r.issuer, []).append(r)

    def find(self, issuer: str, client_id: str | None = None) -> Registration:
        candidates = self._by_issuer.get(issuer, [])
        if not candidates:
            raise LookupError(f"No registration for issuer '{issuer}'")
        if client_id:
            for c in candidates:
                if c.client_id == client_id:
                    return c
            raise LookupError(f"No registration for issuer '{issuer}' + client_id '{client_id}'")
        if len(candidates) == 1:
            return candidates[0]
        raise LookupError(
            f"Issuer '{issuer}' has multiple registrations; a client_id is required to disambiguate."
        )
