# Athar (أثر) — Authorization Matrix

## Roles

- **Administrator (`administrator`)**: Manages local accounts (create, disable, re-enable) and case assignments; can access all cases and their evidence.
- **Investigator (`investigator`)**: Can access **only** cases explicitly assigned to them via `case_memberships`. Knowledge of a case or evidence UUID does not grant access.

## Non-Disclosure Rule

Any request by an investigator for an unassigned or nonexistent `case_id` or `evidence_id` returns **`404 Not Found`** (never `403`) so inaccessible identifiers are not revealed.

## Access Matrix

| Surface / Action | Unauthenticated | Investigator (Unassigned) | Investigator (Assigned) | Administrator |
| --- | --- | --- | --- | --- |
| `GET /`, `GET /health`, `GET /static/*` | 200 | 200 | 200 | 200 |
| `GET /login`, `POST /login` (with CSRF) | 200 / 303 | Redirect `/cases` | Redirect `/cases` | Redirect `/cases` |
| `POST /logout` (with CSRF) | 303 `/login` | 303 `/login` (revokes session) | 303 `/login` (revokes session) | 303 `/login` (revokes session) |
| `GET /cases` | 303 `/login` | 200 (assigned list only) | 200 (assigned list only) | 200 (all cases) |
| `POST /cases` (create case, CSRF) | 303 `/login` | 403 | 403 | 303 (creates case) |
| `GET /cases/{case_id}` | 303 `/login` | **404** | 200 | 200 |
| `POST /cases/{case_id}/members` (CSRF) | 303 `/login` | 403 | 403 | 303 (assigns member) |
| `POST /cases/{case_id}/members/{user_id}/remove` (CSRF) | 303 `/login` | 403 | 403 | 303 (removes member) |
| `GET /admin/accounts` | 303 `/login` | 403 | 403 | 200 |
| `POST /admin/accounts` (CSRF) | 303 `/login` | 403 | 403 | 303 (creates account) |
| `POST /admin/accounts/{user_id}/disable` / `enable` (CSRF) | 303 `/login` | 403 | 403 | 303 (updates status; revokes sessions on disable) |
| `GET /api/cases` | 401 | 200 (assigned list only) | 200 (assigned list only) | 200 (all cases) |
| `GET /api/cases/{case_id}` | 401 | **404** | 200 | 200 |
| `GET /api/cases/{case_id}/evidence` | 401 | **404** | 200 | 200 |
| `GET /api/cases/{case_id}/evidence/{evidence_id}` | 401 | **404** | 200 | 200 |
| `GET /api/evidence/{evidence_id}` | 401 | **404** | 200 | 200 |
| `POST /cases/{case_id}/evidence` (register upload, CSRF) | 303 `/login` | **404** | 303 (registers evidence) | 303 (registers evidence) |
| `GET /cases/{case_id}/evidence/{evidence_id}` | 303 `/login` | **404** | 200 | 200 |
| `GET /cases/{case_id}/evidence/{evidence_id}/download` & `/api/.../download` | 303 / 401 | **404** | 200 (attachment + nosniff) | 200 (attachment + nosniff) |
| `POST /cases/{case_id}/evidence/{evidence_id}/verify` & `/api/.../verify` (CSRF) | 303 / 401 | **404** | 303 / 200 (records verification) | 303 / 200 (records verification) |
| `POST /cases/{case_id}/evidence/{evidence_id}/custody/transfers` & `/api/.../transfers` (CSRF) | 303 / 401 | **404** | Current custodian only (403 otherwise) | Current custodian only (403 otherwise) |
| `POST .../custody/transfers/{id}/accept` & `/decline` (CSRF) | 303 / 401 | **404** | Designated recipient only (403 otherwise) | Designated recipient only (403 otherwise) |
| `POST .../custody/transfers/{id}/cancel` (CSRF) | 303 / 401 | **404** | Requester only (403 otherwise) | Requester only (403 otherwise) |
| `POST .../custody/override` (CSRF) | 303 / 401 | **404** | **403** | Allowed (reason required) |
| `POST .../custody/amendments` (CSRF) | 303 / 401 | **404** | Allowed (reason required) | Allowed (reason required) |
| `GET .../custody/checkpoint` & `/custody/export` | 303 / 401 | **404** | 200 (audited) | 200 (audited) |
| Planned: Report export (`Stage 5+`) | 303 / 401 | **404** | Allowed | Allowed |

## Security Controls

- **Sessions**: Cryptographically random opaque tokens stored only as SHA-256 hashes in `sessions`; cookies are `HttpOnly`, `SameSite=Lax`, with configurable `ATHAR_COOKIE_SECURE`. Sessions expire after `ATHAR_SESSION_TTL_HOURS` and are revoked on `POST /logout` or account disablement.
- **CSRF**: All state-changing browser requests (`POST`) validate a constant-time CSRF token (`403` on missing or invalid token). `GET` requests never mutate database state.
- **Login Throttling**: Persistent counters in `login_throttles` lock out after `ATHAR_LOGIN_MAX_ATTEMPTS` (default `5`) failed attempts within `ATHAR_LOGIN_WINDOW_MINUTES` (default `15`) for `ATHAR_LOGIN_LOCKOUT_MINUTES` (default `15`), returning `429 Too Many Requests`.
- **Account Preservation**: Accounts are disabled (`is_active = false`, `disabled_at` set) rather than deleted so historical custody and audit references remain intact.
