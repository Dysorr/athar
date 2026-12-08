# Security Policy

## Scope

Athar (أثر) is an educational digital evidence integrity and custody laboratory designed for local and single-instance classroom or portfolio deployments. It is **not** certified for courtroom admissibility, regulatory compliance, or multi-tenant production forensic operations.

## Supported Deployment Configuration

- Run with Python 3.12 and dependencies installed from the committed lockfile (`uv sync --frozen`).
- For any non-localhost deployment, run behind an HTTPS reverse proxy with:
  - `ATHAR_ENV=production`
  - `ATHAR_DEBUG=false`
  - `ATHAR_COOKIE_SECURE=true`
  - A randomly generated `ATHAR_SECRET_KEY` of at least 32 characters.
- Keep `ATHAR_DATA_DIR` and `ATHAR_DATABASE_PATH` outside `app/static/` and outside source control.
- Never run `scripts/demo_tamper.py` against non-demo data directories (the script enforces `--demo-mode` and `.athar-demo-marker.json` verification and exposes no web endpoint).

## Dependency Vulnerability Audit

Audit command run against the locked dependency set (`uv.lock`):

```bash
uv export --frozen --no-hashes --no-emit-project -o /tmp/athar-reqs.txt
uvx pip-audit --no-deps --disable-pip -r /tmp/athar-reqs.txt
```

### Audit Findings (2026-12-08)

The locally rerun pip-audit of the updated locked dependency export reported no known
vulnerabilities. pytest was upgraded from 8.4.2 to 9.2.0 to address the previously
reported PYSEC-2026-1845 advisory. The full test suite was rerun after the upgrade.
An advisory scan is point-in-time information, not proof of application security.

## Reporting a Security Issue

If you discover a security bug in Athar, please do not disclose sensitive exploit details in a public issue before a fix is prepared. Report privately to the repository maintainer with:

- A description of the affected route, module, or configuration.
- Minimal reproduction steps using synthetic data only.
- Expected vs. observed behavior.
