# Changelog

## 1.0.0 — 2026-12-10

First public release.

- **Scanner** (`scan.py`): deep static analysis for FastAPI, Starlette, Flask and Django/DRF: mount prefixes (including values from settings), router-level and `Annotated` dependencies, call graphs into services, per-table DB reads and writes in source order, SDK and HTTP calls to third parties, raised HTTP errors with the node they fail at, background tasks, startup hooks and jobs. Routes, entities and imports for Express, Fastify, Koa, Hono, NestJS, Next.js, Spring, Go, Rails, Laravel and ASP.NET. Infrastructure evidence from Docker, CI, ECS, Terraform, Kubernetes, nginx, Caddy, systemd and PaaS configs. Never opens `.env` files.
- **Builder** (`build.py`): merges the scan with a curated `atlas.json`, validates every reference with suggestions, redacts secret-shaped values, and renders one offline HTML file. Helpers: `--list`, `--show`, `--list evidence`, `--source-url`.
- **Viewer**: hand-drawn or clean architecture map, light and dark themes, environments, collapsible layers, animated request traces with a follow camera, sequence diagram, phase bar, failure simulation, data view, Learn glossary (60 concepts), search, deep links, PNG/SVG export.
- **Skill**: `SKILL.md` workflow plus references for the overlay format, investigating infrastructure and writing flows. Installable as a Claude Code plugin.
