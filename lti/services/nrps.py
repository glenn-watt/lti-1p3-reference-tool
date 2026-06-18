"""Names and Roles Provisioning Service (NRPS): fetch the full course roster.

Unlike the launch claims (which describe only the launching user), NRPS returns
every member of the context — including users who have never launched the tool.
Results are paginated via the HTTP Link header (rel="next"); we follow it.
"""
from __future__ import annotations

import requests

from config import Registration
from lti.keys import ToolKeys
from lti.message import LtiLaunch
from lti.services.token import get_access_token

SCOPE_MEMBERSHIPS = "https://purl.imsglobal.org/spec/lti-nrps/scope/contextmembership.readonly"
MEMBERSHIP_MEDIA_TYPE = "application/vnd.ims.lti-nrps.v2.membershipcontainer+json"


class NRPS:
    def __init__(self, launch: LtiLaunch, registration: Registration, keys: ToolKeys):
        url = launch.nrps_url
        if not url:
            raise ValueError("This launch has no NRPS endpoint claim.")
        self.url = url
        self._registration = registration
        self._keys = keys

    def members(self) -> list[dict]:
        token = get_access_token(self._registration, [SCOPE_MEMBERSHIPS], self._keys)
        headers = {"Authorization": f"Bearer {token}", "Accept": MEMBERSHIP_MEDIA_TYPE}

        members: list[dict] = []
        next_url: str | None = self.url
        while next_url:
            resp = requests.get(next_url, headers=headers, timeout=15)
            resp.raise_for_status()
            members.extend(resp.json().get("members", []))
            next_url = self._next_link(resp.headers.get("Link", ""))
        return members

    @staticmethod
    def _next_link(link_header: str) -> str | None:
        for part in link_header.split(","):
            segments = part.split(";")
            if len(segments) < 2:
                continue
            url = segments[0].strip().strip("<>")
            if any('rel="next"' in s.strip() or "rel=next" in s.strip() for s in segments[1:]):
                return url
        return None
