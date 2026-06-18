"""LTI 1.3 claim URIs and a thin wrapper over a validated id_token payload.

The spec namespaces every LTI claim under a long purl.imsglobal.org URI. Keeping
them as named constants keeps the validation/service code readable.
"""
from __future__ import annotations

# Core message claims
MESSAGE_TYPE = "https://purl.imsglobal.org/spec/lti/claim/message_type"
VERSION = "https://purl.imsglobal.org/spec/lti/claim/version"
DEPLOYMENT_ID = "https://purl.imsglobal.org/spec/lti/claim/deployment_id"
TARGET_LINK_URI = "https://purl.imsglobal.org/spec/lti/claim/target_link_uri"
RESOURCE_LINK = "https://purl.imsglobal.org/spec/lti/claim/resource_link"
ROLES = "https://purl.imsglobal.org/spec/lti/claim/roles"
CONTEXT = "https://purl.imsglobal.org/spec/lti/claim/context"
TOOL_PLATFORM = "https://purl.imsglobal.org/spec/lti/claim/tool_platform"
LAUNCH_PRESENTATION = "https://purl.imsglobal.org/spec/lti/claim/launch_presentation"
CUSTOM = "https://purl.imsglobal.org/spec/lti/claim/custom"

# Service claims
AGS_ENDPOINT = "https://purl.imsglobal.org/spec/lti-ags/claim/endpoint"
NRPS_ENDPOINT = "https://purl.imsglobal.org/spec/lti-nrps/claim/namesroleservice"

# Deep Linking
DL_SETTINGS = "https://purl.imsglobal.org/spec/lti-dl/claim/deep_linking_settings"
DL_CONTENT_ITEMS = "https://purl.imsglobal.org/spec/lti-dl/claim/content_items"
DL_DATA = "https://purl.imsglobal.org/spec/lti-dl/claim/data"

# Message types
MSG_RESOURCE_LINK = "LtiResourceLinkRequest"
MSG_DEEP_LINKING = "LtiDeepLinkingRequest"
MSG_DEEP_LINKING_RESPONSE = "LtiDeepLinkingResponse"

LTI_VERSION = "1.3.0"


class LtiLaunch:
    """Convenience accessors over the validated claims."""

    def __init__(self, claims: dict):
        self.claims = claims

    @property
    def message_type(self) -> str:
        return self.claims.get(MESSAGE_TYPE, "")

    @property
    def is_deep_linking(self) -> bool:
        return self.message_type == MSG_DEEP_LINKING

    @property
    def deployment_id(self) -> str:
        return self.claims.get(DEPLOYMENT_ID, "")

    @property
    def user_id(self) -> str:
        return self.claims.get("sub", "")

    @property
    def name(self) -> str:
        return self.claims.get("name") or self.claims.get("email") or self.user_id

    @property
    def email(self) -> str:
        return self.claims.get("email", "")

    @property
    def roles(self) -> list[str]:
        return self.claims.get(ROLES, [])

    @property
    def context(self) -> dict:
        return self.claims.get(CONTEXT, {})

    @property
    def resource_link(self) -> dict:
        return self.claims.get(RESOURCE_LINK, {})

    @property
    def ags(self) -> dict | None:
        return self.claims.get(AGS_ENDPOINT)

    @property
    def nrps_url(self) -> str | None:
        svc = self.claims.get(NRPS_ENDPOINT)
        return svc.get("context_memberships_url") if svc else None

    @property
    def deep_linking_settings(self) -> dict | None:
        return self.claims.get(DL_SETTINGS)
