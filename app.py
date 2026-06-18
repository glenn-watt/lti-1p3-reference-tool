"""LTI 1.3 reference tool — Flask entrypoint.

Endpoints:
  GET  /            health + config sanity page
  *    /login       OIDC third-party initiated login  (Step 1)
  POST /launch      id_token delivery + validation     (Step 2)
  GET  /jwks        the tool's public key set
  POST /deep-link   deep linking content selection -> signed response

Run locally:   flask --app app run --debug
Behind Caddy:  gunicorn 'app:create_app()'
"""
from __future__ import annotations

import secrets

from flask import Flask, Response, jsonify, redirect, render_template, request

from config import Registry, load_registrations, load_tool_config
from lti import message as m
from lti.deep_linking import build_deep_linking_response, ltiResourceLink
from lti.keys import ToolKeys
from lti.launch import LaunchError, MissingStateCookie, validate_launch
from lti.message import LtiLaunch
from lti.oidc import initiate_login
from lti.services.ags import AGS
from lti.services.nrps import NRPS
from lti.store import TTLStore

STATE_COOKIE = "lti_state"


def create_app() -> Flask:
    tool = load_tool_config()
    registry = Registry(load_registrations(tool.registrations_file))
    keys = ToolKeys(tool.private_key_file, tool.public_key_file)
    store = TTLStore()

    app = Flask(__name__)
    app.secret_key = tool.secret_key

    def set_state_cookie(resp: Response, state: str) -> Response:
        # Must be SameSite=None + Secure to survive an LMS iframe (cross-site).
        resp.set_cookie(
            STATE_COOKIE, state,
            max_age=600, secure=True, httponly=True, samesite="None",
        )
        return resp

    @app.get("/")
    def index():
        return render_template("index.html", base_url=tool.base_url, dev_mode=tool.dev_mode)

    # --- Step 1: OIDC login initiation -----------------------------------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        params = request.form.to_dict() if request.method == "POST" else request.args.to_dict()
        issuer = params.get("iss")
        if not issuer:
            return "Missing iss", 400
        try:
            registration = registry.find(issuer, params.get("client_id"))
        except LookupError as exc:
            return f"Unknown platform: {exc}", 400

        redirect_url, state = initiate_login(params, registration, store, tool)
        resp = app.make_response(redirect(redirect_url, code=302))
        return set_state_cookie(resp, state)

    # --- Step 2: launch (id_token validation) ----------------------------
    @app.post("/launch")
    def launch():
        id_token = request.form.get("id_token", "")
        state = request.form.get("state", "")
        cookie_state = request.cookies.get(STATE_COOKIE)

        # We need the issuer to pick the registration; read it from the JWT
        # without verifying (we verify properly inside validate_launch).
        import jwt as pyjwt
        try:
            unverified = pyjwt.decode(id_token, options={"verify_signature": False})
        except Exception:
            return "Malformed id_token", 400
        try:
            registration = registry.find(unverified.get("iss"), unverified.get("aud") if isinstance(unverified.get("aud"), str) else None)
        except LookupError as exc:
            return f"Unknown platform: {exc}", 400

        try:
            claims = validate_launch(id_token, state, cookie_state, registration, store, tool)
        except MissingStateCookie:
            # Re-POST through a first-party context to recover the cookie.
            return render_template("cookie_check.html", id_token=id_token, state=state)
        except LaunchError as exc:
            return f"Launch rejected: {exc}", 401

        launch_obj = LtiLaunch(claims)

        if launch_obj.is_deep_linking:
            # Stash the launch so /deep-link can sign a response against it.
            store.set(f"dl:{state}", claims, 1800)
            return render_template("deep_link.html", launch=launch_obj, state=state)

        # Resource-link launch: keep the launch context alive so the AGS/NRPS
        # buttons on the page can call back into the platform with it.
        launch_id = secrets.token_urlsafe(24)
        store.set(f"launch:{launch_id}", claims, 3600)
        return render_template("launch.html", launch=launch_obj, launch_id=launch_id)

    def _launch_from_id(launch_id: str):
        """Recover a validated launch + its registration for a service call."""
        claims = store.get(f"launch:{launch_id}")
        if not claims:
            return None, None
        aud = claims.get("aud")
        registration = registry.find(claims["iss"], aud if isinstance(aud, str) else None)
        return LtiLaunch(claims), registration

    # --- AGS: post a demo grade ------------------------------------------
    @app.post("/ags/post-grade")
    def ags_post_grade():
        launch_obj, registration = _launch_from_id(request.form.get("launch_id", ""))
        if not launch_obj:
            return "Launch session expired — relaunch from the platform.", 400
        try:
            ags = AGS(launch_obj, registration, keys)
            if ags.lineitem_url:
                ags.submit_score(
                    user_id=launch_obj.user_id, score_given=83, score_maximum=100,
                    comment="Posted by the LTI reference tool.",
                )
                detail = f"Posted 83/100 to the existing line item for {launch_obj.name}."
            elif ags.lineitems_url:
                li = ags.create_line_item(label="Reference Tool Demo", score_maximum=100)
                ags.submit_score(
                    user_id=launch_obj.user_id, score_given=83, score_maximum=100,
                    lineitem_url=li["id"], comment="Posted by the LTI reference tool.",
                )
                detail = f"Created line item '{li.get('label', 'Reference Tool Demo')}' and posted 83/100 for {launch_obj.name}."
            else:
                raise ValueError("This launch exposes no AGS line item or lineitems URL.")
            result = {"ok": True, "detail": detail}
        except Exception as exc:  # noqa: BLE001 — show the platform's error verbatim
            result = {"ok": False, "detail": str(exc)}
        return render_template("service_result.html", heading="Grade passback (AGS)",
                               result=result, launch_id=request.form.get("launch_id", ""))

    # --- NRPS: fetch the roster ------------------------------------------
    @app.post("/nrps/roster")
    def nrps_roster():
        launch_obj, registration = _launch_from_id(request.form.get("launch_id", ""))
        if not launch_obj:
            return "Launch session expired — relaunch from the platform.", 400
        try:
            members = NRPS(launch_obj, registration, keys).members()
            names = [mem.get("name") or mem.get("user_id") or "(no name)" for mem in members]
            shown = ", ".join(names[:25]) + (" …" if len(names) > 25 else "")
            result = {"ok": True, "detail": f"Fetched {len(members)} member(s): {shown}"}
        except Exception as exc:  # noqa: BLE001
            result = {"ok": False, "detail": str(exc)}
        return render_template("service_result.html", heading="Roster (NRPS)",
                               result=result, launch_id=request.form.get("launch_id", ""))

    # --- Deep linking content selection ----------------------------------
    @app.post("/deep-link")
    def deep_link():
        state = request.form.get("state", "")
        claims = store.pop(f"dl:{state}")
        if not claims:
            return "Deep linking session expired.", 400
        launch_obj = LtiLaunch(claims)
        registration = registry.find(claims["iss"])

        title = request.form.get("title", "Reference Activity")
        items = [ltiResourceLink(title=title, url=tool.launch_url)]
        return_url, signed = build_deep_linking_response(launch_obj, items, registration, keys)
        return render_template("deep_link_post.html", return_url=return_url, jwt=signed)

    # --- Public key set --------------------------------------------------
    @app.get("/jwks")
    def jwks():
        return jsonify(keys.jwks())

    return app


if __name__ == "__main__":
    import os
    app = create_app()
    # adhoc TLS for local dev so cookies marked Secure work over https://localhost
    app.run(host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "5000")), ssl_context="adhoc")
