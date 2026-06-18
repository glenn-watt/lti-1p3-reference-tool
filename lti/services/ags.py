"""Assignment and Grade Services (AGS): line items, scores, results.

The launch's AGS endpoint claim tells us the lineitems collection URL, the
scopes we're allowed, and (for a resource-link launch) possibly a single
lineitem URL. With a scoped token we can create line items and POST scores back
to the gradebook.
"""
from __future__ import annotations

from datetime import datetime, timezone

import requests

from config import Registration
from lti.keys import ToolKeys
from lti.message import LtiLaunch
from lti.services.token import get_access_token

SCOPE_LINEITEM = "https://purl.imsglobal.org/spec/lti-ags/scope/lineitem"
SCOPE_LINEITEM_RO = "https://purl.imsglobal.org/spec/lti-ags/scope/lineitem.readonly"
SCOPE_RESULT_RO = "https://purl.imsglobal.org/spec/lti-ags/scope/result.readonly"
SCOPE_SCORE = "https://purl.imsglobal.org/spec/lti-ags/scope/score"


class AGS:
    def __init__(self, launch: LtiLaunch, registration: Registration, keys: ToolKeys):
        endpoint = launch.ags
        if not endpoint:
            raise ValueError("This launch has no AGS endpoint claim.")
        self.lineitems_url: str | None = endpoint.get("lineitems")
        self.lineitem_url: str | None = endpoint.get("lineitem")
        self.allowed_scopes: list[str] = endpoint.get("scope", [])
        self._registration = registration
        self._keys = keys

    def _headers(self, scopes: list[str], content_type: str | None = None) -> dict:
        token = get_access_token(self._registration, scopes, self._keys)
        headers = {"Authorization": f"Bearer {token}"}
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def list_line_items(self) -> list[dict]:
        resp = requests.get(
            self.lineitems_url,
            headers=self._headers([SCOPE_LINEITEM_RO]),
            timeout=15,
        )
        resp.raise_for_status()
        return resp.json()

    def create_line_item(self, label: str, score_maximum: float, resource_id: str | None = None) -> dict:
        payload = {"scoreMaximum": score_maximum, "label": label}
        if resource_id:
            payload["resourceId"] = resource_id
        resp = requests.post(
            self.lineitems_url,
            headers=self._headers([SCOPE_LINEITEM], "application/vnd.ims.lis.v2.lineitem+json"),
            json=payload,
            timeout=15,
        )
        resp.raise_for_status()
        return resp.json()

    def submit_score(
        self,
        user_id: str,
        score_given: float,
        score_maximum: float,
        lineitem_url: str | None = None,
        activity_progress: str = "Completed",
        grading_progress: str = "FullyGraded",
        comment: str | None = None,
    ) -> None:
        target = lineitem_url or self.lineitem_url
        if not target:
            raise ValueError("No lineitem URL: pass one or create a line item first.")
        payload = {
            "userId": user_id,
            "scoreGiven": score_given,
            "scoreMaximum": score_maximum,
            "activityProgress": activity_progress,
            "gradingProgress": grading_progress,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if comment:
            payload["comment"] = comment
        resp = requests.post(
            f"{target.split('?')[0]}/scores",
            headers=self._headers([SCOPE_SCORE], "application/vnd.ims.lis.v1.score+json"),
            json=payload,
            timeout=15,
        )
        resp.raise_for_status()
