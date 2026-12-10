# simple-va-frontend

A plain admin web UI for [simple-va](https://github.com/jackenbaer/simple-va):
sign in with OpenID Connect and manage OCSP responders and revocations.

- Static HTML/CSS/JavaScript – no framework, no build step, no dependencies
- OIDC Authorization Code flow with PKCE (public client), `state` and `nonce`
- Revocations: list, filter, revoke (optionally filled in from the certificate PEM), remove
- Responders: list with subject/issuer/validity/expiry warning, create CSR, upload/renew, remove

```
public/
  index.html      page
  app.js          OIDC login, API calls, views
  x509.js         minimal certificate reader (display only)
  app.css
  settings.json   configuration (see below)
dev-server.mjs    local dev server + API proxy (Node >= 20, no dependencies)
deploy/nginx.conf example for production
```

## Important: same origin

simple-va does not answer CORS requests. The browser must therefore reach the
frontend **and** the private API (`/v1.0.0/...`) under the same origin
(`scheme://host:port`). Put a reverse proxy in front of both
(see [deploy/nginx.conf](deploy/nginx.conf)), or use the dev server locally.

## Configuration: `public/settings.json`

```json
{
  "api_base": "",
  "api_version": "v1.0.0",
  "oidc_issuer_url": "https://keycloak.example.org/realms/myrealm",
  "oidc_client_id": "simple-va-ui",
  "oidc_scope": "openid profile",
  "oidc_provider_logout": true
}
```

| key | meaning |
| --- | --- |
| `api_base` | prefix of the API path; empty = same origin (recommended) |
| `api_version` | API version of simple-va |
| `oidc_issuer_url` | issuer URL of the OIDC provider (must match `oidc_issuer_url` of simple-va) |
| `oidc_client_id` | public client of this frontend |
| `oidc_scope` | requested scopes; add one if your provider needs it to issue the API audience |
| `oidc_provider_logout` | `true`: "Sign out" also ends the session at the provider (`end_session_endpoint`) |

## OIDC provider and simple-va

1. Create a **public** client (no secret) for the frontend, e.g. `simple-va-ui`:
   - Standard / authorization code flow, PKCE `S256`
   - Redirect URI: `https://va-admin.example.org/` (exactly the URL the page is served at)
   - Post-logout redirect URI: the same URL
   - Web origin (CORS for the token endpoint): `https://va-admin.example.org`
2. Make the provider put simple-va's `oidc_audience` into the access tokens of
   this client (Keycloak: audience mapper). The audience must differ from the client ID:
   simple-va only accepts access tokens, not ID tokens.
3. Restrict access with `oidc_role_claim` / `oidc_required_role` in simple-va
   (e.g. `realm_access.roles` / `va-admin`), otherwise everybody who can get a
   token for the audience is admin.

simple-va itself needs no frontend-specific setting (`oidc_frontend_client_id`
only configures its built-in UI).

When simple-va rejects a token (expired, wrong audience, missing role) the UI
drops it and shows the login page again with a hint. Tokens are kept in
`sessionStorage` of the tab only; there are no refresh tokens, sign in again
once the session has expired.

## Local test stack (Docker)

[deploy/local/](deploy/local/) starts Keycloak (pre-configured realm), simple-va
(built from `../simple-va-backend`) and this frontend behind nginx:

```bash
cd deploy/local && docker compose up -d --build
```

| URL | |
| --- | --- |
| http://localhost:3000/ | frontend – `admin`/`admin` or `alice`/`alice` (role `va-admin`), `bob`/`bob` (no role, rejected) |
| http://localhost:8180/admin/ | Keycloak admin console – `admin`/`admin` |
| http://localhost:8081/ocsp | public OCSP endpoint |

Test passwords and plain HTTP: for local use only. `docker compose down -v`
also deletes the simple-va data (key, responders, revocations). After editing
a mounted config file, restart the whole stack (`docker compose down && docker compose up -d`):
all containers share the network namespace of `frontend`.

## Development

```bash
# backend listening on localhost:8080
SIMPLE_VA_BACKEND=http://localhost:8080 node dev-server.mjs
# -> http://127.0.0.1:3000/   (register this URL as redirect URI)
```

`PORT` and `HOST` change the listen address. For a backend with a self-signed
TLS certificate set `NODE_EXTRA_CA_CERTS=/path/to/ca.pem`.

## Production

Serve `public/` with any web server and forward `/v1.0.0/` to the private
listener of simple-va, see [deploy/nginx.conf](deploy/nginx.conf). Set these
headers for the page:

- `Content-Security-Policy` with `connect-src 'self' <issuer origin> <token endpoint origin>`
  (the page uses no inline scripts or styles)
- `Referrer-Policy: no-referrer` (the authorization code is in the URL after the redirect)
- `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `frame-ancestors 'none'`
- HTTPS only (`Strict-Transport-Security`) – tokens must not travel in plain text
