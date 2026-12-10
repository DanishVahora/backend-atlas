# atlas.json — format reference

`atlas.json` is the curated overlay that `build.py` merges on top of the scanner's model (`scan.json → model`). Everything is optional; an empty `{}` builds. Keep it focused on what static analysis cannot know.

## Contents
1. Top-level keys
2. Nodes (kinds, tiers, fields)
3. Edges
4. Segments and steps
5. Flows (matching, annotate, new flows)
6. Merge rules
7. Worked example

---

## 1. Top-level keys

| key | type | purpose |
|---|---|---|
| `project` | object | `name`, `tagline`, `description` (markdown), `stack` (array, overrides detected) |
| `settings` | object | `defaultStyle` (`"sketch"`/`"clean"`), `defaultEnv`, `showHelperCalls` (bool) |
| `environments` | array | `[{"id": "prod", "label": "Production (EC2)"}, ...]` — enables the env switcher; first is default |
| `tiers` | array | add/rename tiers or set `collapsed`, `columns`, `zone`, `description`; new tiers can use `"after": "<tier id>"` |
| `tierOrder` | array | explicit tier order (ids) |
| `zones` | array | `[{"id": "aws", "label": "AWS · eu-west-1 VPC", "description": "..."}]` — a tier with `"zone": "aws"` is drawn inside that box; consecutive tiers with the same zone share one box |
| `groups` | array | `[{"id": "ec2-prod", "label": "EC2 instance (prod)"}]` — nodes with `"group": "ec2-prod"` in the same tier get a dashed box around them |
| `nodes` | array | add nodes, enrich scanned ones, hide or replace them |
| `edges` | array | add labelled connections, enrich scanned ones |
| `segments` | object | named step sequences, mainly `ingress` (and `ingress@<env>`) |
| `flows` | array | enrich scanned flows, add new ones |
| `featured` | array | flow ids or `"METHOD /path"` strings shown under "Start here" |
| `notes` | array | callouts on the overview: `"text"` or `{"text": "...", "kind": "warn"}` |
| `concepts` | object | add or override Learn cards: `{"envelope-encryption": {"title": ..., "category": "integrations", "oneLiner": ..., "how": [...], "why": ..., "analogy": ..., "watchOut": [...], "related": [...]}}` |
| `layout` | object | default node positions `{"node-id": [x, y]}` (copy from the viewer: Help → Copy layout) |

## 2. Nodes

```json
{
  "id": "alb",
  "label": "Application Load Balancer",
  "kind": "load-balancer",
  "tier": "network",
  "sub": "HTTPS :443 → targets :8000",
  "summary": "Public entry point for staging traffic.",
  "role": "Terminates TLS with the ACM certificate, then forwards to healthy ECS tasks on port 8000. Health check: GET /api/v1/health.",
  "tech": ["AWS ALB"],
  "facts": [{"label": "Listener", "value": "443 HTTPS"}, {"label": "Health check", "value": "/api/v1/health"}],
  "refs": [{"path": "infra/ecs/task-definition.json", "line": 1, "label": "port mapping"}],
  "confidence": "inferred",
  "env": ["stag"],
  "group": null,
  "order": 1
}
```

- **id** — any stable string. Scanner ids: `client`, `app`, `mw:<Class>`, `py:<module>` (routers, guards, services), `src:<file>` (non-Python), `db:main`, `cache:redis|memcached`, `store:s3`, `queue:*`, `ext:<name>`. Use short readable ids for infra (`dns`, `sg-api`, `alb`, `ec2-prod`, `uvicorn`).
- **kind** — picks the icon, colour, size and Learn card:
  - clients: `user` `browser` `desktop` `mobile` `client` `partner` `service-client`
  - edge: `dns` `cdn` `waf` `api-gateway`
  - network: `firewall` `vpc` `subnet` `nat` `load-balancer` `reverse-proxy`
  - compute: `vm` `container` `cluster` `function` `paas` `process` `process-manager`
  - app: `app` `middleware` `websocket`; api: `router` `guard`; domain: `service` `module` `repository`
  - jobs: `worker` `job` `scheduler`
  - data: `database` `replica` `nosql` `vector` `cache` `storage` `search` `queue`
  - external: `external` `llm` `email` `sms` `payment` `auth-provider` `kms` `secrets` `monitoring` `analytics`
  - delivery: `repo` `ci` `registry` `iac`
- **tier** — the row: `clients`, `edge`, `network`, `compute`, `app`, `api`, `domain`, `jobs`, `data`, `external`, `delivery` (plus any you add).
- **summary** (what it is, generic) vs **role** (what it does in *this* system, specific). Both accept light markdown: `**bold**`, `` `code` ``, `[link](https://...)`, `- lists`, blank-line paragraphs.
- **confidence** — omit for confirmed; `"inferred"` (implied by evidence) or `"assumed"` (placeholder) draw it dashed with a "?".
- **env** — only shown when that environment is selected (omit = all environments).
- **onResponse** — what this node does to the response on the way back (shown on return hops).
- **concept** — override the Learn card id (defaults from kind).
- **hidden: true** removes a scanned node (and steps touching it). **replacedBy: "<id>"** removes it and rewires every edge, step, segment and `failsAt` to the replacement — use it to swap the placeholder `client` for real clients, or to merge two noisy modules.

## 3. Edges

```json
{"from": "alb", "to": "ecs-task", "label": "HTTP :8000", "kind": "sync", "protocol": "HTTP", "description": "Target group forwards to the task's private IP."}
```

`kind`: `sync` (solid), `async` (dashed), `data` (to a data store), `replication` (dashed, both ends), `deploy` (dotted). `id` defaults to `from->to`; scanned edges merge with yours by that id. `env` works like on nodes. Edge labels appear on curated edges always, on scanned ones only while tracing.

## 4. Segments and steps

A segment is a reusable list of steps. Every scanned API flow begins with `{"use": "ingress"}`; whatever you define as `segments.ingress` is spliced in there. The ingress must **end at the `app` node** (the scanned framework app), because the scanned steps continue from it. For several environments, define `ingress@prod`, `ingress@stag`; the viewer picks the one matching the selected environment, falling back to `ingress`.

Step fields:

| field | meaning |
|---|---|
| `from`, `to` | node ids (same id = work inside one node) |
| `kind` | `request` forward hop on the HTTP path (the response retraces these automatically) · `call` / `return` nested call into another component and back · `query` round trip in one step (DB query, DNS lookup, SDK call) · `internal` work inside a node · `async` background / fire-and-forget · `response` / `error` explicit return hops (rarely needed) |
| `label` | short (≤ 50 chars), shown on the packet and in the sequence diagram |
| `detail` | 1–3 sentences, markdown; shown in the inspector |
| `phase` | `network` `middleware` `routing` `guards` `handler` `response` (segment steps default to `network`) |
| `data` | example payload, headers or SQL (string or JSON) |
| `latency` | e.g. `"~20 ms"` |
| `ref` | `{"path": "app/x.py", "line": 12, "symbol": "fn()"}` |
| `tables` | `{"read": [...], "write": [...]}` |
| `back` | on `request` steps: `{"label", "detail"}` for the return hop |
| `minor` | hidden unless "Helpers" is on |
| `inferred` | drawn as inferred |

Ingress example (EC2 behind nginx):

```json
"segments": {
  "ingress": [
    {"from": "web", "to": "dns", "kind": "query", "label": "resolve api.example.com", "detail": "The browser asks DNS for the API host's IP (cached for the record's TTL)."},
    {"from": "web", "to": "sg-api", "kind": "request", "label": "HTTPS :443", "detail": "The packet reaches the instance's security group; inbound 443 is allowed from anywhere."},
    {"from": "sg-api", "to": "nginx", "kind": "request", "label": "TLS terminated", "detail": "nginx decrypts HTTPS with the Let's Encrypt certificate.", "back": {"label": "re-encrypt + gzip"}},
    {"from": "nginx", "to": "gunicorn", "kind": "request", "label": "proxy_pass :8000"},
    {"from": "gunicorn", "to": "app", "kind": "request", "label": "ASGI request to a worker"}
  ]
}
```

## 5. Flows

Match a scanned flow by `endpoint` (`"POST /api/v1/orders"`, method + full path as `--list flows` prints) or by `id`. Fields you give win; `steps`, if given, **replace** the trace — usually you want `annotate` instead.

```json
{
  "endpoint": "POST /api/v1/orders",
  "title": "Place an order",
  "story": "Creates the order and reserves stock in one transaction, then charges the card through Stripe. The response returns before the confirmation email is sent.",
  "responses": [
    {"status": 402, "description": "Payment declined", "when": "Stripe declines the card; the order is rolled back.", "failsAt": "ext:stripe"}
  ],
  "annotate": [
    {"match": {"to": "db:main", "label": "write orders"}, "set": {"detail": "One transaction inserts the order and decrements `inventory`; a unique index prevents double orders.", "data": "INSERT INTO orders (...) VALUES (...)"}},
    {"match": {"to": "ext:stripe"}, "set": {"detail": "PaymentIntent with an idempotency key, so a retried request never charges twice.", "latency": "300–800 ms"}},
    {"match": {"label": "send_confirmation"}, "set": {"detail": "Queued as a background task after the response."}, "all": true}
  ]
}
```

- `annotate[].match` — any step fields; `label` matches a case-insensitive substring, other keys match exactly. First match only, unless `"all": true`. A match that hits nothing is a build warning.
- `responses` you provide **merge** into the scanned list by `status`: if exactly one scanned response has that status, yours updates it; if several do, yours updates the one whose `description` contains (or is contained in) yours; otherwise it is added. Add `"replaceResponses": true` to the flow to replace the list outright. `when` explains the failure in plain words; `failsAt` is the node where it happens; the error then travels back the way the request came.
- `ingress`: name of another segment to use instead of `ingress` for this flow — e.g. `"ingress": "ingress-internal"` for endpoints that another service calls server-to-server rather than the public client.
- Other flow fields: `title`, `summary`, `story`, `group` (sidebar section), `auth` (array of labels), `request` (`{"path": [...], "query": [...], "body": "Model"}`), `kind` (`api` `job` `lifecycle` `event` `deploy` `other`), `trigger` (jobs), `autoReturn: false` (no response journey), `hidden: true`.

New flows (deploy pipeline, webhook, cron job) need `id`, `kind`, `title`, `group` and explicit `steps`:

```json
{
  "id": "deploy-production", "kind": "deploy", "title": "Deploy to production", "group": "Delivery", "autoReturn": false,
  "story": "A manual GitHub Actions run copies the code to the instance and restarts the service.",
  "steps": [
    {"from": "dev", "to": "github", "kind": "request", "label": "workflow_dispatch"},
    {"from": "github", "to": "actions", "kind": "request", "label": "run production.yml"},
    {"from": "actions", "to": "ec2-prod", "kind": "request", "label": "rsync over SSH", "ref": {"path": ".github/workflows/production.yml", "line": 20}},
    {"from": "ec2-prod", "to": "systemd", "kind": "internal", "label": "systemctl restart api"}
  ]
}
```

## 6. Merge rules

- `project`, `settings`: deep-merged, yours win.
- `tiers`: merged by id; order kept unless `tierOrder`; new tiers appended or placed `after` one.
- `nodes`, `edges`: merged by id; object fields deep-merge, **lists replace** (so `refs`/`facts` you give replace the scanned ones). `hidden`, `replacedBy` as above.
- `segments`: yours replace the scanned ones by key.
- `flows`: merged by id/endpoint; lists replace except `responses` (merged by status); `annotate` applies to the merged steps.
- Anything referencing an unknown node fails the build with suggestions.

## 7. Worked example

A Django app on Render with Postgres and Redis, called by a React SPA and a mobile app:

```json
{
  "project": {"name": "Acme API", "tagline": "Orders and inventory for the Acme storefront",
              "description": "Django REST API serving the React storefront and the iOS app."},
  "featured": ["POST /api/orders/", "POST /api/auth/login/", "GET /api/products/"],
  "notes": ["Render runs 2 web instances behind its router; Redis is Render Key Value."],
  "nodes": [
    {"id": "web", "label": "Storefront (React)", "kind": "browser", "tier": "clients", "role": "SPA on Vercel; calls the API with a JWT.", "refs": [{"path": "README.md", "line": 12}]},
    {"id": "ios", "label": "iOS app", "kind": "mobile", "tier": "clients", "confidence": "inferred"},
    {"id": "client", "replacedBy": "web"},
    {"id": "dns", "label": "Cloudflare DNS", "kind": "dns", "tier": "edge", "confidence": "inferred"},
    {"id": "render-router", "label": "Render load balancer", "kind": "load-balancer", "tier": "network", "role": "Terminates TLS and spreads requests across instances.", "refs": [{"path": "render.yaml", "line": 1}]},
    {"id": "gunicorn", "label": "gunicorn (4 workers)", "kind": "process", "tier": "compute", "refs": [{"path": "render.yaml", "line": 9}]},
    {"id": "db:main", "label": "PostgreSQL (Render)", "role": "Managed Postgres 15; daily backups."},
    {"id": "github", "label": "GitHub", "kind": "repo", "tier": "delivery"}
  ],
  "edges": [
    {"from": "web", "to": "dns", "label": "DNS lookup"},
    {"from": "render-router", "to": "gunicorn", "label": "HTTP :10000"},
    {"from": "github", "to": "render-router", "label": "auto-deploy on push", "kind": "deploy"}
  ],
  "segments": {
    "ingress": [
      {"from": "web", "to": "dns", "kind": "query", "label": "resolve api.acme.com"},
      {"from": "web", "to": "render-router", "kind": "request", "label": "HTTPS :443"},
      {"from": "render-router", "to": "gunicorn", "kind": "request", "label": "HTTP to an instance"},
      {"from": "gunicorn", "to": "app", "kind": "request", "label": "WSGI call to a worker"}
    ]
  }
}
```
