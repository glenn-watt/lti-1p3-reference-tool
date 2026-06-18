# LTI 1.3 Reference Tool

A working, open-source **LTI 1.3 / LTI Advantage** tool, implemented from first
principles in Python + Flask. It does the hard parts by hand on purpose — the
OIDC handshake, JWT/JWKS signature validation, the OAuth2 client-credentials
grant, Assignment & Grade Services, Names & Roles, and Deep Linking — so the
code is a readable reference, not a black box.

## What it implements

| Piece | File | Status |
|-------|------|--------|
| OIDC third-party login initiation | `lti/oidc.py` | ✅ core |
| id_token validation (signature + claims + nonce) | `lti/launch.py` | ✅ core |
| Public JWKS endpoint | `lti/keys.py`, `app.py` | ✅ core |
| OAuth2 client-credentials grant | `lti/services/token.py` | ✅ |
| Assignment & Grade Services (AGS) | `lti/services/ags.py` | ✅ |
| Names & Roles (NRPS) | `lti/services/nrps.py` | ✅ |
| Deep Linking 2.0 response | `lti/deep_linking.py` | ✅ |
| iframe third-party-cookie recovery | `templates/cookie_check.html` | ✅ |

## Quick start (local, against saLTIre)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python scripts/gen_keys.py          # writes keys/private.pem + keys/public.pem
cp .env.example .env                # then edit FLASK_SECRET_KEY + TOOL_BASE_URL
cp registrations.example.json registrations.json
```

The tool must be reachable over **https** by saLTIre. Two options:

- **Tunnel** your local app: `cloudflared tunnel --url https://localhost:5000`
  (or ngrok) and set `TOOL_BASE_URL` to the tunnel hostname.
- **Run on the VPS** behind Caddy (see Docker section) and use your real domain.

Then start it:

```bash
python app.py        # serves https on :5000 with an ad-hoc dev cert
```

### Wiring up saLTIre (the platform emulator)

1. Go to <https://saltire.lti.app/platform>. **Sign in with a Google ID** so the
   platform endpoints are *static* — otherwise they rotate every session and
   you'll re-paste them constantly.
2. Open the **Security Model** page, select LTI **1.3.0**, and enter the tool's
   details:
   - Initiate login URL → `https://YOUR_HOST/login`
   - Redirect URI → `https://YOUR_HOST/launch`
   - Public keyset URL → `https://YOUR_HOST/jwks`
3. From saLTIre's **Platform Details** section, copy its values into
   `registrations.json`: `issuer`, `client_id`, the authorization endpoint
   (`auth_login_url`), token endpoint (`auth_token_url`), JWKS URL
   (`key_set_url`), and `deployment_id`.
4. Click **Connect** in saLTIre. You should land on the success page showing the
   validated claims. Use saLTIre's message inspection to see exactly what was
   sent at each hop.
5. Flip the **Message** type to a Deep Linking request to exercise that flow, and
   use saLTIre's **Service** menu to verify AGS/NRPS calls.

`LTI_DEV_MODE=true` relaxes the cookie-based CSRF check so iframe/third-party
cookie blocking doesn't get in your way while iterating. **Set it to `false` in
production** — the `state` cookie check is real CSRF defense.

## Docker / VPS (production-ish)

```bash
# point Caddyfile at your real hostname first
docker compose up --build
```

Caddy obtains and renews a Let's Encrypt cert automatically; the tool runs under
gunicorn behind it.

## The launch flow, in one breath

`platform → /login (we mint state+nonce, redirect to platform auth) →
platform signs id_token, form-POSTs to /launch → we verify signature via the
platform's JWKS (by kid), check iss/aud/exp/iat/nonce/deployment_id → render
claims`. For services we sign a client-assertion JWT, trade it at the token
endpoint for a scoped bearer token, and call AGS/NRPS. For Deep Linking we sign
the content-items response with our private key and POST it back.

## Known gotchas baked in (and where)

- **Third-party cookies in iframes** — tools launch inside the LMS iframe, so the
  `state` cookie is set `SameSite=None; Secure`, with a Storage Access API
  recovery page (`templates/cookie_check.html`) when the browser still blocks it.
- **JWKS key rotation** — platforms rotate signing keys; we look up the key by the
  `kid` in the token header and keep the JWKS cache short (`lti/launch.py`).
- **Nonce replay** — each nonce is stored server-side and consumed exactly once
  (`lti/store.py` `pop`). Single-process only — see below.
- **Multi-node state** — the in-memory store is fine for one process. Run more
  than one worker/node and you must share state (Redis), or launches that land
  on a different node than the login will fail with "expired/consumed".

## Next steps

- [ ] Clean "Passed" against saLTIre (login + deep linking + grade services)
- [ ] Point at self-hosted Moodle on the VPS
- [ ] Register a personal D2L/Brightspace dev account → test against `devcop.brightspace.com`
- [ ] Swap `TTLStore` for Redis before going multi-worker
- [ ] Write the first teardown post (the OIDC handshake or the iframe-cookie fix)

## License

MIT (suggested — add a LICENSE file).
