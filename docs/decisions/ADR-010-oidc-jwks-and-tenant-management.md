# ADR-010: OIDC/JWKS Authentication and Control-Plane vs Tenant-Plane Management

- **Status**: Accepted
- **Date**: 2026-12-29
- **Last verified**: 2026-12-29
- **Drift triggers**:
  - Adding a backend token-exchange proxy for confidential OIDC clients or IdPs restricting browser CORS on `token_endpoint`
  - Supporting self-serve multi-tenant signup (would require relaxing `app_user` read-only privileges on `public.tenants`)
  - Changes to `PyJWT` `PyJWKSet` parsing or asymmetric algorithm allowlists
  - Changes to `public.tenant_members`, `public.tenant_groups`, or `public.tenant_group_members` RLS policies

## Y-Statement

In the context of deploying Sentinel RAG outside local demo mode for security-sensitive teams, facing the lack of external identity provider integration, key rotation, and tenant/member lifecycle management, we decided for **strictly separated `AUTH_MODE=oidc` asymmetric JWKS verification with direct browser Authorization Code + PKCE (`S256`) login, an operator-only tenant provisioning CLI (`MIGRATION_DATABASE_URL`), and `FORCE RLS` tenant-plane member/group APIs synchronized with OpenFGA**, to achieve **zero algorithm confusion, zero persisted browser JWTs, 0-ms member suspension, and preservation of `public.tenants` read-only guarantees for `app_user`**, accepting **that IdPs must permit browser CORS on `token_endpoint` and that platform operators provision/suspend tenants via CLI rather than an HTTP super-admin route**.

## Context

Prior to Item #3, `ZeroTrustJWTMiddleware` verified a single static signing key (`JWT_SECRET_KEY`), the Next.js workbench booted exclusively from `/api/v1/demo/bootstrap`, and tenants could only be created by `scripts/seed_demo.py`. Real deployments require compatibility with Keycloak, Auth0, Entra ID, Okta, and similar OpenID Providers without weakening any Phase 1–5B isolation boundary.

## Decision

1. **Strict `AUTH_MODE=static|oidc` separation**:
   - `AUTH_MODE=static` preserves existing local development, demo routes, and offline test compatibility.
   - `AUTH_MODE=oidc` allows asymmetric algorithms only (`RS256/384/512`, `ES256/384/512`, `EdDSA`), forbids `ENABLE_LOCAL_DEMO_ROUTES=true`, enforces deployed-env `https://` + non-private-IP SSRF guards on discovery/JWKS URLs, and uses async `httpx` + `PyJWKSet` with TTL caching and rate-limited unknown-`kid` refresh.
   - Claim extraction checks exact keys first (supporting Auth0 dotted URIs like `https://sentinel.example/tenant_id`) before traversing dot-paths (supporting Keycloak `realm_access.roles`), with configurable `JWT_ROLE_MAPPING`.
2. **Public SPA PKCE (`S256`) with in-memory tokens**:
   - `GET /api/v1/auth/config` exposes non-secret login mode and discovered OIDC endpoints.
   - Only the single-use PKCE handshake record (`state`, `code_verifier`, `nonce`) resides transiently in `sessionStorage` across the top-level redirect and is deleted immediately before token exchange.
   - Access tokens and ID tokens remain strictly in React memory (`AuthProvider`).
3. **Split control-plane vs tenant-plane management**:
   - `public.tenants` stays strictly `SELECT`-only for `app_user`. Platform operators run `python -m backend.app.cli.tenants {create,suspend,activate,inspect}` over `MIGRATION_DATABASE_URL` under transaction-local `set_config('app.tenant_id', :tid, true)`.
   - Tenant `admin`s manage `tenant_members`, `tenant_groups`, and `tenant_group_members` via `/api/v1/tenant/*` under `FORCE RLS`, with advisory-lock last-active-admin `409` guards, pre-flushed `AuditLog` entries, and OpenFGA `tenant`/`group` tuple synchronization with revert-on-error.
   - `bind_and_verify_tenant_session` folds a read-only `tenant_members.status` subquery into its existing verification round-trip so suspended members fail closed immediately (`403`) even before short-lived JWTs expire.

## Consequences

- **Positive**: Works out of the box with standard OIDC providers; preserves all 10-table `FORCE RLS` invariants and `app_user` read-only `public.tenants`; supports real user/group autocompletion in the Document Share dialog.
- **Negative / Trade-offs**: Browser-direct PKCE requires IdP CORS configuration on `token_endpoint`; `static` vs `oidc` mode is mutually exclusive per backend instance.
