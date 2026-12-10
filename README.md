<div align="center">

<img src=".claude-plugin/icon.png" width="88" alt="">

# Backend Atlas

**Turn any backend codebase into an interactive architecture map,<br>then watch a real API request travel through it, hop by hop.**

A skill for [Claude Code](https://code.claude.com) and other Agent Skills tools. It reads your code and deploy config,<br>draws the system from DNS to database, and lets you trace every endpoint.

[![CI](https://github.com/DanishVahora/backend-atlas/actions/workflows/ci.yml/badge.svg)](https://github.com/DanishVahora/backend-atlas/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2b8a3e.svg)](LICENSE)
[![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-3b5bdb.svg)](#install)
[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-SKILL.md-6741d9.svg)](https://agentskills.io)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-e67700.svg)](#run-it-without-an-agent)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-868e96.svg)](#privacy-and-honesty)

**[Open the live demo](https://danishvahora.github.io/backend-atlas/)** · [Install](#install) · [How it works](#how-it-works) · [Supported stacks](#supported-stacks) · [FAQ](#faq)

<img src="docs/assets/hero.gif" width="100%" alt="Backend Atlas tracing POST /api/v1/items through Traefik, the FastAPI app, the auth dependency and PostgreSQL, with an explanation of each hop">

<sub>A real trace of <code>POST /api/v1/items/</code> in the open-source <a href="https://github.com/fastapi/full-stack-fastapi-template">Full Stack FastAPI Template</a>. <a href="https://danishvahora.github.io/backend-atlas/">Try it yourself.</a></sub>

</div>

---

## Why

Every team has the same whiteboard diagram: client → DNS → load balancer → server → database. It is drawn from memory, it goes stale within weeks, and it cannot answer the question new engineers actually ask:

> *"What really happens when I call this endpoint?"*

Backend Atlas draws that diagram **from the code and the deploy config**, redraws it whenever you re-run it, and makes every endpoint explorable: which guard checks the token, which service runs, which tables are read and written, which third-party API is called, and what each piece of infrastructure does on the way.

It is built for three moments:

- **Onboarding.** A new engineer gets the whole system on one page, with every box explained in plain language.
- **Changing code with confidence.** See every endpoint that touches a table, a service or a third-party API before you change it.
- **Learning the infrastructure.** Click a security group, a reverse proxy or an EC2 instance to learn what it does to a request, and see where it lives in *your* setup.

## What you get

One self-contained HTML file. No server, no account, works offline, safe to commit.

<table>
<tr>
<td width="50%"><img src="docs/assets/overview.png" alt="Architecture map"><br><b>The map.</b> Your system as layered rows, hand-drawn or clean, light or dark. Clients, DNS, proxies, containers, the app and its middleware, routers, guards, services, data stores, third parties and CI/CD. Pan, zoom, drag, collapse layers, switch environments.</td>
<td width="50%"><img src="docs/assets/trace.png" alt="Trace of a login request"><br><b>Every API, traced.</b> Pick an endpoint and press play: a packet travels each hop while the camera follows, synced with a sequence diagram. Each step says what happens, why, and links to the exact line of code.</td>
</tr>
<tr>
<td width="50%"><img src="docs/assets/simulate.png" alt="Failure simulation"><br><b>"What happens on a 403?"</b> Every error the code can raise is listed with its cause. Press <i>Simulate</i> and watch the request fail at the exact guard or service, then the error travel back.</td>
<td width="50%"><img src="docs/assets/learn.png" alt="Learn view"><br><b>Learn the infrastructure.</b> 60 plain-language concept cards (DNS, TLS, security groups, load balancers, ASGI servers, JWT, connection pools, queues…), each linked to the real component in your system.</td>
</tr>
<tr>
<td width="50%"><img src="docs/assets/data.png" alt="Data view"><br><b>The data model.</b> Every table your ORM defines, with columns, relations, and the endpoints that read or write it.</td>
<td width="50%"><img src="docs/assets/dark.png" alt="Dark mode, clean style"><br><b>Dark mode, clean style, deep links.</b> Share <code>index.html#flow=post-api-v1-items&step=14</code> and a teammate lands on the same hop. Export the map as PNG or SVG.</td>
</tr>
</table>

## Install

### Claude Code (recommended)

```text
/plugin marketplace add DanishVahora/backend-atlas
/plugin install backend-atlas@backend-atlas
```

Then open any backend repository and ask:

```text
map out how this backend works
```

Claude scans the code, investigates how it is deployed, writes the curated overlay and builds `.atlas/index.html`. Other prompts that work:

- `show me how POST /api/orders flows through the system, step by step`
- `make an architecture diagram of our infra from the code`
- `/backend-atlas:backend-atlas` to invoke the skill directly

<details>
<summary>Other ways to install</summary>

**From a terminal**

```bash
claude plugin marketplace add DanishVahora/backend-atlas
claude plugin install backend-atlas@backend-atlas
```

**As a plain skill folder** (Claude Code reads `~/.claude/skills/` for all projects, or `.claude/skills/` inside one repo)

```bash
git clone https://github.com/DanishVahora/backend-atlas.git
cp -r backend-atlas/skills/backend-atlas ~/.claude/skills/
```

**Other Agent Skills tools.** The skill follows the [Agent Skills](https://agentskills.io) `SKILL.md` format, so tools that load skill folders (for example Codex, Cursor or Gemini CLI) should be able to use `skills/backend-atlas` from their own skills directory. These are not tested yet; reports are welcome.

</details>

### Run it without an agent

The two scripts are plain Python 3.9+ with no dependencies. On their own they give you the auto-traced map; the agent adds the infrastructure and the explanations.

```bash
python3 skills/backend-atlas/scripts/scan.py /path/to/your/api
python3 skills/backend-atlas/scripts/build.py /path/to/your/api/.atlas --open
```

## How it works

```mermaid
flowchart LR
  repo["Your repo<br/>code · Dockerfile · CI · IaC"] -->|"scan.py<br/>static analysis"| scan["scan.json<br/>routes · call graphs ·<br/>DB reads/writes · SDK calls"]
  repo -.->|"Claude reads the deploy<br/>files and docs"| overlay["atlas.json<br/>infra · ingress path ·<br/>stories · failure causes"]
  scan --> build{{"build.py<br/>merge + validate"}}
  overlay --> build
  build --> page["index.html<br/>one offline file"]
```

1. **Scan.** `scan.py` parses the code (Python with the `ast` module, other languages with careful pattern matching). For every endpoint it records the full route with mount prefixes, the guards and dependencies that run first, the services it calls, the tables each step reads and writes, the SDK and HTTP calls to third parties, and the errors that can be raised along the way. It also inventories Dockerfiles, CI workflows, task definitions, Terraform, Kubernetes, nginx and PaaS configs.
2. **Investigate.** Static analysis sees the code, not the cloud. Claude reads that evidence to work out how a request really reaches the app (DNS, TLS, proxy, firewall, host, process manager) and writes it to `atlas.json`, together with plain-language stories for the most important flows. Anything implied but not proven is marked *inferred*.
3. **Build.** `build.py` merges the two, checks every reference (with "did you mean" suggestions), redacts anything that looks like a secret, and renders one HTML file.

Re-run steps 1 and 3 after code changes: the curated overlay survives, and the build warns you about anything that no longer matches. The [example overlay](examples/full-stack-fastapi-template/atlas.json) behind the live demo shows what a curated atlas looks like.

## Supported stacks

| Stack | Endpoints | Step-by-step traces | Tables |
|---|---|---|---|
| **FastAPI**, Starlette | Nested routers, mount prefixes from settings, router-level dependencies, `Annotated` aliases, WebSockets | Full call graph: guards, services, DB reads/writes per table, third-party calls, raised errors, background tasks | SQLAlchemy, SQLModel |
| **Flask** | Blueprints, `register_blueprint` prefixes | Full call graph | Flask-SQLAlchemy |
| **Django**, DRF | `urls.py`, `include()`, routers, ViewSets and `@action` | Full call graph, permission classes | Django ORM |
| **Express**, Fastify, Koa, Hono, NestJS, Next.js | Routes with resolved `app.use()` mounts | Import-based, marked inferred | Prisma, TypeORM, Mongoose |
| Spring, Go (gin, echo, chi, gorilla, net/http, fiber), Rails, Laravel, ASP.NET | Routes | Import-based, marked inferred | JPA |

**Infrastructure evidence:** Dockerfile, docker compose, GitHub Actions, GitLab CI, CircleCI, ECS task definitions, Terraform (including security-group rules), Kubernetes manifests, nginx, Caddy, systemd units, Procfile, Fly, Render, Vercel, Heroku, Serverless, SAM, pm2, supervisord, Alembic and Prisma migrations.

**Third parties detected:** AWS (S3, SES, SQS, SNS, KMS, Lambda, Secrets Manager, DynamoDB, Bedrock and more), OpenAI, Anthropic, Gemini / Vertex AI, Stripe, Twilio, SendGrid, SMTP, Redis, Memcached, Kafka, RabbitMQ, MongoDB, Elasticsearch, Sentry, and any HTTP API whose URL comes from your settings.

For stacks without full tracing, Claude reads the handlers of the key flows and writes their steps by hand.

## Privacy and honesty

- **Local only.** Nothing is uploaded. The scanner never executes your code; it only reads files.
- **No secrets.** It never opens `.env` files or key material and records environment variable *names* only. The build redacts public IPs, AWS account ids and token-shaped strings, and tells you where.
- **No made-up infrastructure.** Boxes and hops that are implied but not proven are drawn dashed with a "?", and the final report lists them for you to confirm.
- **Zero dependencies.** Python standard library and one HTML file. The page loads three Google Fonts when online and falls back to system fonts offline.

## FAQ

<details>
<summary><b>Does it send my code anywhere?</b></summary>

No. The scripts run locally and make no network calls. When you use the skill through Claude Code, Claude reads your files the same way it does for any other task.
</details>

<details>
<summary><b>How long does it take?</b></summary>

The scan takes seconds: about half a second for the demo project (the FastAPI full-stack template: 23 endpoints, about 150 source files), and it grows roughly with the number of files. A fully curated atlas (infrastructure, ingress path and stories for the key flows) is usually 15 to 30 minutes of agent time.
</details>

<details>
<summary><b>How accurate are the traces?</b></summary>

For Python they come from the code itself: every step links to the line it was derived from. Static analysis cannot follow dynamic dispatch or routes registered in loops, so treat a trace as a strong guide rather than a guarantee. Flows reviewed by Claude are marked *curated*; the rest are *auto-traced*.
</details>

<details>
<summary><b>Should I commit the output?</b></summary>

Commit `.atlas/atlas.json`, the curated overlay. `scan.json` and `index.html` are regenerated by the scripts, so most teams ignore them, or publish `index.html` with GitHub Pages as this repo does.
</details>

<details>
<summary><b>Can I edit the map by hand?</b></summary>

Yes. `atlas.json` is plain JSON: add nodes, rename things, annotate steps, add flows the scanner cannot see (deploys, webhooks, cron jobs). The format is documented in [`atlas-format.md`](skills/backend-atlas/references/atlas-format.md).
</details>

<details>
<summary><b>Microservices or a monorepo?</b></summary>

Point the scan at one service directory at a time today. One map across several services is on the roadmap.
</details>

## Roadmap

- One map across several services and repositories
- Deeper call-graph tracing for TypeScript and Go
- Import OpenTelemetry traces to show real latencies on each hop
- Architecture diff: what changed between two commits

Have an idea or a stack that is not detected well? [Open an issue](https://github.com/DanishVahora/backend-atlas/issues/new/choose).

## Contributing

Contributions are welcome, especially reports with a small example of a stack the scanner misses. Run the tests with `python -m unittest discover -s tests -v` and see [CONTRIBUTING.md](CONTRIBUTING.md).

If Backend Atlas helped you understand a system, a star helps other people find it.

[![Star History Chart](https://api.star-history.com/svg?repos=DanishVahora/backend-atlas&type=Date)](https://star-history.com/#DanishVahora/backend-atlas&Date)

## License

[MIT](LICENSE) © Danish Vahora.

The live demo is generated from the [Full Stack FastAPI Template](https://github.com/fastapi/full-stack-fastapi-template) by Sebastián Ramírez, used under the MIT License. Backend Atlas is an independent project and is not affiliated with Anthropic or the FastAPI project.
