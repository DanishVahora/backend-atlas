---
name: backend-atlas
description: Turn a backend codebase into an interactive, Excalidraw-style local web page that maps the whole architecture (clients, DNS, firewalls and security groups, load balancers, servers and containers, the app, middleware, routers, guards, services, databases, caches, queues, third-party APIs, CI/CD) and traces every API endpoint hop by hop with an animated request, a sequence diagram, failure simulation and a Learn glossary that explains each piece (EC2, security groups, load balancers, JWT guards...). Use it whenever someone wants to visualize, diagram, map, document, explain or onboard onto a backend, server or API architecture; asks how requests flow through their system or how an endpoint works end to end; wants an architecture diagram generated from code instead of drawn in Excalidraw, draw.io or Miro; wants to understand their deployment or infrastructure; or mentions an architecture map, system map or "trace this API", even without asking for a web page.
---

# Backend Atlas

Build a living, explorable map of a backend from its code and deploy configuration. The result is one self-contained HTML file (no server, works offline) with:

- **Map**: the system as layered rows, like a whiteboard diagram. Hand-drawn or clean style, light or dark, pan/zoom/drag, collapsible code layers, environment switcher (prod / staging).
- **Traces**: every API endpoint (and startup hooks, jobs) as a step-by-step journey. A packet animates through DNS → firewall → load balancer → server → middleware → router → guards → services → database / third parties and back, synced with a sequence diagram, a phase bar, and code links that open in the editor. Error responses can be replayed ("what happens on a 401?").
- **Data**: every table the ORM defines, its columns and relations, and which endpoints read or write it.
- **Learn**: plain-language cards for every concept present in the system (what a security group does to a packet, what a reverse proxy is for), each linked back to the real component.

The work splits cleanly: `scripts/scan.py` does the mechanical part (routes, call graphs, DB access, SDK calls, infra evidence) deterministically; you add what static analysis cannot know — how the system is actually deployed and what the important flows mean — in a small curated file, `atlas.json`. `scripts/build.py` merges the two and renders the page.

`${CLAUDE_SKILL_DIR}` below is this skill's directory; Claude Code fills it in when the skill loads (if you see the literal text, use the directory this SKILL.md was loaded from). Run the scripts with `python3` on macOS/Linux or `python` on Windows: any Python 3.9+, no packages to install. Output goes to `<repo>/.atlas/` unless the user wants it elsewhere.

## Workflow

### 1. Scan

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/scan.py" <repo> --out <repo>/.atlas
```

Stdlib-only Python 3.9+, read-only on the repo, takes seconds. It prints a summary (stack, endpoint count, code nodes, tables, external services) and an **infra evidence** list — the Dockerfiles, CI workflows, task definitions, Terraform, nginx/systemd/Procfile/PaaS configs it found, each with hints like "copies code to a server with rsync; restarts systemd unit api". Everything else is in `.atlas/scan.json`.

Depth by stack: Python (FastAPI, Starlette, Flask, Django/DRF) gets full call-graph traces — mount prefixes, router-level dependencies, guards, service calls, per-table DB reads/writes, SDK calls, raised HTTP errors. Express, NestJS, Fastify, Next.js, Spring, Go (gin/echo/chi/gorilla/net/http/fiber), Rails, Laravel and ASP.NET get routes, entities and import-based "may call" steps (marked inferred); for those, reading the handlers yourself matters more in step 4.

If the scan finds no routes, check the summary's warnings, then look at how the app registers routes and tell the user what the scanner missed rather than inventing flows.

### 2. Investigate the real topology

Static analysis sees the code, not the cloud. Before writing anything, establish how a request actually reaches this app in production. `python3 "${CLAUDE_SKILL_DIR}/scripts/build.py" <repo>/.atlas --list evidence` prints every infra finding with its facts, the external services seen in code, the env var names (names like `DATABASE_URL`, `REDIS_URL`, `AWS_REGION`, `*_API_URL` tell you what the app talks to) and the docs worth reading. Then read the evidence files themselves and the README / deploy docs.

Answer these, citing the file that proves each answer:

1. Where does the code run? (VM via SSH/systemd, container on ECS/Kubernetes/Cloud Run, Lambda, PaaS) — is there more than one environment, deployed differently?
2. What sits in front of it? (DNS, CDN, WAF, load balancer, API gateway, reverse proxy) and where is TLS terminated?
3. What firewalls or network boundaries apply? (security groups, VPC/subnets, host firewall)
4. What runs the process? (uvicorn/gunicorn workers, pm2, systemd, supervisor, Docker HEALTHCHECK)
5. Which data stores and third parties are really used, and are any managed (RDS, ElastiCache, S3)?
6. Where do config and secrets come from? How does code get deployed (CI/CD)?

`references/investigating-infra.md` maps evidence to conclusions for each platform and gives ready-made ingress recipes (EC2+nginx, ALB+ECS, API Gateway+Lambda, Kubernetes, PaaS). Read it now.

Be honest about uncertainty. Something seen in code or config is `confirmed`; something implied but not shown (an ECS service is almost always behind an ALB, but no ALB is defined in this repo) is `inferred`, and the viewer draws it dashed with a "?". Never present a guess as fact, and never invent infrastructure with no evidence at all — leave it out or add it as inferred and list it in your report. If you can ask the user, a couple of targeted questions ("Is production behind an ALB or straight to the instance? Is DNS on Route 53 or Cloudflare?") beat guessing.

### 3. Write `.atlas/atlas.json`

This overlay is small, human-readable, and survives re-scans; commit it. Start from what the scan produced — `python3 "${CLAUDE_SKILL_DIR}/scripts/build.py" <repo>/.atlas --list nodes|flows|tiers|segments` prints ids, and `--show <node-id>` prints one node with its summary, refs and connections — and add:

- `project`: name, one-line tagline, a short description.
- **Real clients** (web app, mobile, desktop, partner/internal callers — CORS origins and README are good evidence) and replace the placeholder `client` with them (`{"id": "client", "replacedBy": "web"}`).
- **Infra nodes** for every confirmed or inferred hop: DNS, CDN/WAF, firewall/security group, load balancer or reverse proxy, the host (VM/container/function), the app-server process, managed data stores, secrets store, CI/CD and registry. Give each a `summary` (what it is), a `role` (what it does *here*, with specifics), `facts` (ports, instance types, worker counts — from config), `refs` (the files that prove it) and `confidence`.
- **The `ingress` segment**: the hops from the client to the `app` node. Every API flow starts with `{"use": "ingress"}`, so this one path animates in front of all endpoints. Add `back` labels where the return trip does something (e.g. nginx adds headers). For several environments, add `ingress@<env>` variants and tag env-specific nodes with `"env": ["prod"]`.
- **Edges** between infra nodes with protocol labels ("HTTPS :443", "HTTP :8000", "SQL :5432").
- Polish code nodes the scan created: better labels for middleware and external APIs (`ext:openrouter` → "OpenRouter (LLM gateway)"), a `role` on the important ones, `onResponse` on middleware that acts on the way back (gzip, CORS headers).
- Optional structure: `zones` (a VPC or cloud account drawn around several tiers), `groups` (a box around nodes that share a host), `environments`, `featured` flows, `notes` (one-line callouts shown on the overview).

`references/atlas-format.md` has the complete schema, merge rules and a worked example. Read it before writing the file.

### 4. Curate the flows that matter

The scan already traced every endpoint. Pick the 5–12 flows a new engineer most needs (login/auth, the core business writes, anything touching money, LLMs or other third parties, websockets, the slowest or most failure-prone path) and for each add, by `endpoint`:

- a `story`: 2–4 sentences on what the request achieves and the interesting part of how;
- `annotate` entries that attach a plain-language `detail` (and `data` examples, `latency` hints) to the key steps the scan found — match them by `to`/`label`, don't rewrite whole traces. `build.py <repo>/.atlas --show "POST /api/orders"` prints the flow's steps with their exact labels, plus its responses;
- `when` on error responses so "Simulate" explains the failure ("token expired", "device not approved");
- add flows the scanner cannot see: deploy pipeline, webhooks from outside, scheduled jobs, startup.

For stacks without deep tracing (anything not Python), the scanned steps are import-based guesses. For each key flow, read the handler and give it explicit `steps` instead: start with `{"use": "ingress"}`, then the router → middleware/guards → services → data stores and third parties you actually saw, with `ref`s to the lines.

Put the best 3–5 in `featured`. `references/writing-flows.md` covers how to pick and phrase these, with examples.

### 5. Build and check

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/build.py" <repo>/.atlas          # writes .atlas/index.html
python3 "${CLAUDE_SKILL_DIR}/scripts/build.py" <repo>/.atlas --open   # also opens it
```

The build validates every reference and prints errors with "did you mean" suggestions; fix them and rebuild until it is clean, and read the warnings (an `annotate` that matched nothing means a step label changed). If you have a browser tool, open the page and look: the overview should read top to bottom like a whiteboard diagram, and a featured flow should play end to end without gaps. Otherwise open it with `--open` and ask the user to look.

### 6. Report

Tell the user, briefly: the path to `index.html` (as a `file://` link), what the map shows (layers, endpoint count, environments), which flows you curated, and — most important — what is **inferred** and needs their confirmation. Suggest committing `.atlas/atlas.json` and git-ignoring `.atlas/scan.json` and `.atlas/index.html` (both regenerable); don't edit `.gitignore` without asking.

## Ground rules

- **Never put secrets in the atlas.** The scanner never opens `.env` files or key material and records env var names only. Follow the same rule: no values of secrets, tokens, connection strings, or internal credentials. Hostnames and public IPs are usually unnecessary too; describe ("Ubuntu EC2 instance in eu-west-1") rather than paste. `build.py` redacts public IPs, AWS account ids and token-shaped strings it finds in `atlas.json` and warns you.
- **Read-only on the codebase.** The skill writes only inside `.atlas/` (or wherever the user chose).
- **The map is a claim about their system.** Every confirmed node should be traceable to a file (`refs`); inferred ones must say so. A smaller true map beats a bigger plausible one.
- **Explain for a smart newcomer.** Summaries and details should make sense to a developer who knows code but has never touched this infra. Concrete beats generic: "security group sg-api allows 443 from anywhere and 22 from the office VPN" over "controls traffic".

## Updating an existing atlas

When `.atlas/atlas.json` already exists, re-run the scan and the build; curated content is kept and the auto-traced flows pick up code changes. Then read the build warnings: annotations that no longer match, flows whose endpoint disappeared, nodes that vanished. Fix those and add anything new (new infra, new key flows).

## Troubleshooting

- *Routes missing or prefixes wrong* — look for `routes:` warnings in `scan.json`; routers built dynamically (loops, factories) cannot be resolved statically. Add those flows by hand.
- *Traces too long* — helper calls are already hidden in the viewer by default; prefer `annotate` over deleting steps. `--depth 3` on the scan shortens deep call chains.
- *A node is noise* — hide it (`{"id": "...", "hidden": true}`) or merge it into another (`"replacedBy"`).
- *Huge repo* — the scan caps discovery at 80k files and flags it; point it at the service directory.
