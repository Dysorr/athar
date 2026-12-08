# Local verification - 2026-12-08

## Scope

Reviewed the supplied source ZIP and its matching SHA-256 file. Work used a separate
checkout, disposable accounts, and synthetic evidence. No original user evidence was
modified. The app ran locally without a development-platform account or services.

## Corrections

- Added the tzdata runtime package so Asia/Amman and other IANA zones work on Windows.
- Upgraded pytest from 8.4.2 to 9.2.0; refreshed its lockfile and reran tests.
- Migrations now create missing private/database directories on a fresh installation.
- Explicit database URLs now resolve consistently and cannot place SQLite under static assets.
- Initial custodian identity and displayed name now agree with the submitting account.
- Added private-response no-store and anti-framing headers.
- Malformed offline custody documents now fail cleanly instead of raising tracebacks.
- Fixed navigation wrapping on narrow screens and duplicate-submit cancellation.
- Added regression coverage and portable fixture line-ending rules.
- Updated export allowlist to include documentation screenshots and .gitattributes.

## Verification results

- Windows, Python 3.12: 45 passed, 1 skipped. The skipped test requires the ability to
  create real symbolic links; this account does not have that Windows privilege.
- Dependency audit of the updated locked export: no known vulnerabilities reported.
- Real localhost HTTP: interactive admin creation, three-account login, case creation,
  investigator restrictions, CSRF, multipart upload with Asia/Amman timestamp,
  independently checked SHA-256, byte-identical download, recipient acceptance,
  wrong-actor and repeated acceptance rejection, four report formats, offline verifier,
  synthetic tamper detection, restart persistence, and server-side logout revocation.
- Browser: login and evidence verification confirmed. Desktop and 390px evidence layouts
  inspected; narrow navigation overflow corrected. Screenshots use synthetic records.
- Export: fresh extraction, isolated dependency installation, migrations, and full suite
  are checked before handing over the final archive.

## Practical limits

Docker and hosted GitHub Actions have not been run. No GitHub repository has been
created or pushed as part of this local review. One dependency emits a deprecation
warning for the current TestClient/httpx integration; it does not fail the tests.

This is an educational, single-instance lab, not a comprehensive security audit or a
certified forensic platform. Files and database records remain modifiable by a host
administrator. Hashes do not establish authenticity; retain checkpoints externally.

Upload-size checks apply when handling the parsed upload. Multipart parsing may spool
incoming data before application validation; use a reverse-proxy request-body limit
and restrict network access for anything beyond local demonstration. Concurrent upload
quota reservations are not implemented, so the lab quota is not a hard concurrent
multi-user disk limit. No malware scanner is included; uploads remain inert downloads.
