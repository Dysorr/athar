# Third-Party Open-Source Notices

Athar (أثر) is built on the following open-source Python packages (exact resolved versions are recorded in `uv.lock`). Each package remains subject to its respective upstream license and copyright notice:

- **FastAPI** — MIT License
- **Starlette** — BSD-3-Clause License
- **Uvicorn** — BSD-3-Clause License
- **SQLAlchemy** — MIT License
- **Alembic** — MIT License
- **Pydantic & Pydantic-Settings** — MIT License
- **Jinja2 & MarkupSafe** — BSD-3-Clause License
- **argon2-cffi** — MIT License
- **python-multipart** — Apache-2.0 License
- **pytest & httpx** (development/testing) — MIT / BSD-3-Clause Licenses

To inspect full upstream license metadata in an installed environment, run:

```bash
uv run python -c "import importlib.metadata as m; print('\n'.join(f'{d.metadata[\"Name\"]} {d.version}: {d.metadata.get(\"License-Expression\") or d.metadata.get(\"License\", \"see package metadata\")}' for d in sorted(m.distributions(), key=lambda x: x.metadata['Name'].lower())))"
```
