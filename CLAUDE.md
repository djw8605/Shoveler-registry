# CLAUDE.md

Guidance for working in this repo. Keep it current when conventions change.

## What this is

A small, self-contained **OAuth2 token issuer** for the
`xrootd-monitoring-shoveler` (replaces a Keycloak deployment). Site operators
never log in: the shoveler generates its own RSA key, registers the public key
at `/register`, and waits as pending until a member of the one admin group
(CILogon login) approves it, unless an admin gave it a one-time registration
token. It then authenticates at `/token` with a JWT signed by its private key
(`private_key_jwt`) to fetch short-lived RS256 JWTs that RabbitMQ validates
against this service's published JWKS. No shared secret. Shovelers also POST
health reports to `/report` with that access token; the dashboard shows them.

Design ethos: **small and boring**. A few hundred lines across a handful of
files, clarity over cleverness. Do not add infrastructure (Celery, Redis, an
ORM, a JS framework, the Tailwind Play CDN) — the stack is fixed (see README).
Charts are uPlot (vendored from npm at build time, plain JS, no CDN).

## Module map (`portal/`)

| File | Responsibility |
| --- | --- |
| `config.py` | `Settings` dataclass loaded once from env via `get_settings()` (lru_cache). All env parsing lives here. |
| `db.py` | stdlib `sqlite3` (WAL), schema init, and all SQL. No ORM. One connection per operation. |
| `keys.py` | RSA key gen/load, JWKS, `KeyStore`, manifest-based rotation. CLI: `python -m portal.keys generate|list`. |
| `registration.py` | `/register` logic (`register`): token-less pending registration or an admin-made bearer registration token, RFC 7591 metadata validation, idempotent retry. |
| `tokens.py` | `/token` logic (`issue_token`): `private_key_jwt` assertion verification + replay check, claim building, registration-token generation/hashing, in-process `RateLimiter`. |
| `health.py` | `/report` body validation (`parse_report`), the health rules and onset (`assess` → `Health` with `summary`/`advice`/`since`), and the views of reports: chart `series`, `hourly`, `current`, `totals`, `restarts`, and the tracker (`trackers` → `Block`s, bucketed in SQL by `db.report_buckets`; `runs`, `pin_onset`, `describe`). One state vocabulary: `health.LABELS`. |
| `authz.py` | `is_admin(admin_group, groups, admin_subs=, sub=)`: the only authorization check (group member or allow-listed sub). |
| `auth.py` | CILogon OIDC relying-party flow via Authlib's Starlette client (auth-code + PKCE + nonce), ID-token validation, `isMemberOf` group capture, session helpers. |
| `main.py` | `create_app(settings)` factory: routes, `SessionMiddleware`, CSRF, the `render()`/`admin_user()`/`refuse()` helpers, machine endpoints (`/token`, `/register`, `/report`). |
| `expire.py` | Expiry subcommand (idle clients, stale pending registrations, old health reports): `python -m portal.expire`. |
| `templates/` | Jinja2: `base`, `macros`, `login`, `dashboard`, `shoveler` (one shoveler's health), `registration_token`, `not_authorized`. |
| `static/js/` | `charts.js` draws the uPlot charts from the `#series` JSON the shoveler page embeds; `refresh.js` reloads the dashboard and an enabled shoveler's page every minute, pausably (a meta refresh fails WCAG 2.2.1), keeping open `<details>` and waiting while a chart is zoomed or a form is being filled in; `copy.js` drives the `.js-copy` buttons (clipboard, or select-and-tell where refused). |

## Dev setup & commands

```bash
# Python 3.12 is REQUIRED (pyproject requires-python >=3.12); 3.11 will fail to install.
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

# CSS + uPlot (Node only at build time). Tailwind v3 — uses @tailwind directives + tailwind.config.js.
npm install
npm run build              # CSS (minified) + uPlot into portal/static/vendor/; npm run watch:css to rebuild CSS on change

# Run (factory mode — create_app() reads settings from env)
uvicorn --factory portal.main:create_app --reload --port 8080

# Tests
pytest
```

Required env vars to run/serve: see `.env.example`. Tests do NOT need env —
they construct `Settings(...)` directly (see `tests/conftest.py`).

## Conventions & invariants (don't break these)

- **Two credential kinds, never conflated.** `CILOGON_*` = the portal's OWN
  OIDC client creds, including a client secret (logs humans in). The clients
  in the `clients` table = what this service ISSUES to shovelers; they have
  **keys, not secrets** (we store only their public JWK). Keep naming explicit
  in code and docs.
- **No shared secrets with shovelers.** Never reintroduce client secrets or
  accept a client's private key: `/register` rejects JWKs with private members.
- **Registration tokens:** `secrets.token_urlsafe(32)`, single-use, expiring,
  shown exactly once. Store only the **SHA-256** hash (fast hash is deliberate:
  256 random bits, and `/register` looks tokens up by hash; don't "upgrade" it
  to argon2). Spend + create client atomically (`db.register_client`). Never log
  a registration token, client assertion or minted token at any level.
- **Signing keys** (and the generated `session.secret` beside them): written
  `0600`, never logged, never returned,
  never committed (`.gitignore` covers `*.pem`, `manifest.json`, `data/`). All
  public keys (active + retired) are published in JWKS; only the newest signs.
  With `SIGNING_KEY_FILE` (an operator-supplied key, e.g. the one RabbitMQ
  already trusts, kid `SIGNING_KEY_ID`) that key alone signs and is the only
  one in JWKS; nothing is generated (`keys.load_external_key`).
- **`/token`:** `private_key_jwt` only. Verify with `algorithms=["RS256"]`
  ONLY (no `none`/HS256 confusion), the stored `kid`, `iss == sub ==
  client_id`, an accepted `aud` (`Settings.token_endpoint_audiences`), required
  `exp`/`iat`/`jti`, a capped lifetime, and a one-time `jti`. Every failure is
  a uniform `401 {"error":"invalid_client"}` (never reveal which). Minted
  tokens' `aud` must equal `RESOURCE_SERVER_ID` exactly — no surrounding
  whitespace.
- **`/report`:** Bearer access token minted by this service only: RS256,
  `kid` from our KeyStore (`KeyStore.public_key`), `iss`/`aud`/`exp`, and an
  approved, enabled client (`tokens.verify_access_token`). Every failure is the
  same `401 invalid_token`. Bad bodies are `400 invalid_request`; unknown metric
  names are ignored. Reports past `METRICS_RETENTION_HOURS` are trimmed, but a
  client's latest report is always kept.
- **`/register`:** every bad token is the same `401 invalid_token`; bad
  metadata is `400 invalid_client_metadata` and must NOT spend the token. No
  `registration_access_token` (RFC 7592 is out of scope).
- **Pending (token-less) registration:** only when there is NO Authorization
  header (a present-but-bad token is always 401, never pending). Pending
  clients have NULL site/owner, get `400 authorization_pending` at `/token`
  only AFTER their assertion verifies, are kept out of the client list and
  idle-expiry, and are capped and purged. An admin approves one and types its
  site label; `owner_*` records that admin (or the token's creator).
- **Reject vs delete** (the UI says **Block key**, and **Forget** for a
  pending row or **Unblock** for a blocked one; "Delete" is only the
  irreversible deletion of a shoveler). Reject keeps the row as `pending = 1, disabled = 1,
  disabled_reason = 'rejected'` (`db.REJECTED`), so a retry with the same key
  gets it back from `/register` and `invalid_client` from `/token`; it is out
  of the pending cap and never purged. Delete (`db.delete_pending_client`)
  forgets a pending or rejected row, so the key may register again. Only a
  DISABLED approved shoveler can be deleted (`db.delete_disabled_client`); its
  reports go with it (`ON DELETE CASCADE`).
- **Browser POSTs are CSRF-protected.** Every form includes the per-session
  `csrf_token`; handlers call `_check_csrf`. Actions that stop, remove or
  restore access also ask first (Forget, which only drops a request that can
  come back, does not), via the `confirm_form` macro: the question goes in
  `data-confirm` (an escaped attribute), never spliced into a JS string, where
  a quote in a site label would skip the question or run as script. New POST
  routes must do the same.
- **Authorization:** one check, `authz.is_admin`. Admins are members of
  `ADMIN_GROUP` (COmanage, via CILogon's `isMemberOf`, captured into the
  session at login) OR CILogon subs listed in `ADMIN_SUBS` (exact match; a
  stopgap while group claims aren't released, kept in deploy config, not a
  file). Everyone else gets the not-authorized page. Every browser route
  calls `admin_user()` first (POSTs answer non-admins with `refuse()`).
  Admins can do everything: approve/reject, tokens, disable/re-enable any
  shovelers. A site is only a display label, never a grant. No per-site
  groups, no owner-only checks. Group changes take effect on next login.
- **Sessions:** cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` whenever
  `PORTAL_BASE_URL` is https.
- **Config:** add new settings in `config.py` (parse env + default there), then
  thread through `create_app`. Don't read `os.environ` elsewhere.
- **DB access:** open a connection with `db.connect(...)`, do work in
  `try/finally: conn.close()`. Add new SQL as functions in `db.py`, not inline.
  Clients with `pending = 1` have no site: filter them out of anything that
  treats clients as belonging to a site.

## CSS / templates

- `assets/app.css` + `tailwind.config.js` are the **source of truth**.
  `portal/static/css/app.css` is a **build artifact** — gitignored, regenerated
  by `npm run build:css` and by the Docker build. So is
  `portal/static/vendor/uPlot.iife.min.js` (`npm run build:js`); uPlot's CSS is
  `@import`ed into `assets/app.css`. After editing templates, the
  build re-scans `portal/templates/**/*.html` and purges unused classes.
- Reuse `templates/macros.html` (`button`, `confirm_form`, `card`, `badge`,
  `flash`, `pending_list`, `blocked_list`, `shoveler_actions`, and for
  health `health_badge`, `health_text`, `rate`, `count`, `state_block`,
  `tracker`, `tracker_strip`, `tracker_legend`, `tracker_changes`) instead of
  copy-pasting long utility-class strings. The base template links the compiled
  CSS and nothing else (no CDN); pages with charts add uPlot and `charts.js` in
  their `scripts` block. Chart data goes in the page as JSON (`tojson`), never
  fetched from another endpoint.
- Health states look the same everywhere (badge, tracker, legend, dashboard
  strip): green healthy, amber no packets, red not publishing, hollow red not
  reporting; "no packets" and "no data" blocks are half height so states
  differ by shape too. Red is only for states, so the charts never use it.
  Show times in UTC. Registration and token badges stay neutral (slate,
  indigo for an unused token), never the health hues.
- Buttons (`button` variants, rules in its macro comment): one variant per
  action, wherever it stands, so a colour means one thing. `primary` the
  page's action; `secondary` routine or undoing a stop (Re-enable, Forget,
  Unblock, Copy); `caution` (red text) stops or refuses something that can be
  undone or replaced (Block key, Disable, Revoke); `danger` (filled red)
  cannot be undone (Delete). Pass `sr=` to name the row for screen readers,
  `href=` for a link styled as a button. Links use `.link`, and `.tap` makes a
  small link or toggle a 44 px target on phones. A table row that opens a
  page uses `.row-link`; anything in it to copy, hover or press goes in a
  `relative z-10` wrapper.
- Dashboard: the Health card lists every enabled shoveler (with its
  client_id); disabled ones, which have no health, are in their own card with
  Re-enable and Delete. Disable lives on a shoveler's own page. Blocked keys
  come last, so however many there are they never push Health down. Flash messages
  name the site and may link to it (`_flash(..., link=(href, label))`). Rules that style uPlot's own markup go outside any
  `@layer` in `assets/app.css`, or Tailwind purges them.

## Testing notes

- `tests/conftest.py` builds an isolated `Settings` per test (tmp DB, tmp key
  dir, `admin_group="shoveler-admins"`) and a `TestClient` with
  `base_url="https://testserver"` so the **Secure** session cookie is sent back.
- `tests/helpers.py` (imported as `helpers`) generates shoveler RSA keys, JWKs,
  Go-client-shaped assertions, and seeds tokens/clients (`seed_token`,
  `seed_client`, `seed_pending`). Use it rather than inserting rows by hand.
- For routes needing a logged-in user, monkeypatch `portal.main.current_user`
  to return a `UserInfo` with the right `groups` (`("shoveler-admins",)` for an
  admin);
  it's resolved as a module global at call time. CSRF token is scraped from a
  prior `GET` of the page.
- Coverage lives in `test_register`, `test_token` (incl. discovery),
  `test_report` (`/report`), `test_health` (rates and health rules),
  `test_db`, `test_jwks`, `test_authz`, `test_expire`, `test_login` (CILogon
  login via Authlib, IdP stubbed), `test_flow` (browser
  lifecycle), `test_admin` (incl. the Health card and shoveler page). Add to
  the matching file. `helpers.seed_report` inserts reports directly.

## Gotchas

- Installing on Python 3.11 fails the `requires-python` gate — use 3.12.
- A `Secure` cookie won't round-trip over plain http (TestClient or local). Use
  an https base URL in tests; locally the app still works, but the CSRF-guarded
  POST flow needs https to exercise end to end.
- The rate limiter and key cache are in-process — they assume a single replica
  (the k8s Deployment is `replicas: 1` with a shared volume by design).
- The data PVC is ReadWriteOnce: the Deployment must stay `strategy: Recreate`
  and the CronJob keeps its pod affinity to the portal pod's node. Never give
  the CronJob pod the `app: shoveler-auth-portal` label (Service/Deployment
  select on it).
- Python deps live only in `pyproject.toml`; the Dockerfile reads them from
  there. Don't re-list them in the Dockerfile.

## Ops quick reference

- Rotate keys: `python -m portal.keys generate`, then reload/restart so the new
  active key loads. Retired keys stay in JWKS until old tokens expire.
- Expiry: `python -m portal.expire` (k8s CronJob in `k8s/base/cronjob.yaml`).
- Build image: `docker build -t shoveler-auth-portal .` (multi-stage; final
  image has no Node/node_modules; runs non-root).
- Publish image: CI pushes to GHCR from `main` (`:latest`) and `v*` tags
  (semver). Release = push a `vX.Y.Z` tag, then bump `images: newTag` in the
  overlay (`k8s/overlays/*/kustomization.yaml`). Full deploy steps: README
  "Deploying to Kubernetes".
- k8s layout: kustomize `k8s/base` (generic) + `k8s/overlays/tiger` (tiger
  cluster, namespace `osgdev`, host `shoveler-auth.osgdev.chtc.io` (osgdev's
  own Traefik), context `dweitzel2-tiger-dex`, NOT the default
  nautilus context). Settings live in the overlay's committed `config.env`
  (ConfigMap); nothing in this repo is secret. The CILogon client comes from
  the pre-existing Secret `shoveler-auth-oidc-secret` (keys `client.id`,
  `client.secret`), the access-token signing key from Secret
  `shoveler-auth-signing-key` (`private.pem`, mounted by the overlay's
  `signing-key.yaml`); the session secret is generated on the volume
  (`keys.load_or_create_session_secret`). Never commit a Secret. Validate with
  `kubectl kustomize k8s/overlays/tiger`. No `commonLabels` in the base (see
  the CronJob label gotcha).

## Repo hygiene

- Default branch is `main`. Don't commit `data/`, `*.pem`, `manifest.json`,
  `.env`, `node_modules/`, or the compiled CSS.
- Keep README, `.env.example`, and the overlays' `config.env` in sync when env
  vars change.
