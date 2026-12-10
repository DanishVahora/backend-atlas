# Writing flows people learn from

The scanner gives every endpoint an accurate skeleton: middleware, guards, the calls the handler makes, DB reads and writes per table, SDK calls, raised errors. Your job is to make the important ones *explain themselves*. A curated flow should let a new engineer answer: what does this request do, what does it touch, what can go wrong, and where is the code.

## Contents
1. Choosing what to curate
2. The story
3. Annotating steps
4. Failure paths
5. Flows the scanner cannot see
6. Style
7. Example

---

## 1. Choosing what to curate

Aim for 5–12 flows. Look at `build.py <dir> --list flows` and `scan.json` and pick, in roughly this order:

1. **The entry flow** — login, token refresh, or the first call a client makes after start-up (often a "bootstrap"/"me"/"catalog" endpoint). It explains auth once for everything else.
2. **The core business write** — the thing the product exists to do (create order, file claim, submit form). Usually the longest trace with the most tables written.
3. **Anything touching money, PII or LLMs** — payments, encryption, de-identification, model calls: these are the parts people are afraid to change.
4. **Real-time or long-lived** — websockets, streaming, uploads.
5. **The health check** — short, and the one ops staff hit first; a good first "play".
6. **A flow with a cache** — shows hit vs miss (`304 Not Modified`, ETags, cache-aside).
7. **Jobs and lifecycle** — the scanned startup hook, scheduled jobs, deploys.

The flows a node lists under "N flows pass through here" in the viewer, and `flowCount` in `--list nodes`, show which components matter most.

## 2. The story

`story` replaces `summary` at the top of the flow inspector. 2–4 sentences, present tense, concrete:

> Returns the product catalogue for the shopper's region. The response is cached per region and catalogue version, so most calls never reach Postgres; clients send `If-None-Match` and get a 304 when nothing changed. The region comes from the store's settings, read through the pricing service.

Say what the request achieves, then the one or two non-obvious mechanics (cache, transaction, idempotency, fallback). Do not restate the step list.

## 3. Annotating steps

Use `annotate` to attach meaning to the steps the scanner found; rewriting `steps` throws away the code links and breaks on the next scan.

- Match on `to` (node id) and a distinctive `label` substring: `{"match": {"to": "db:main", "label": "write orders"}}`. Run `build.py` — a match that hits nothing is reported.
- `detail`: what happens and why it matters, 1–3 sentences. "Inserts the order and its line items in one transaction; the unique index on (customer_id, cart_id) makes a double submit fail with 409."
- `data`: a realistic example — request headers, a JSON body fragment, the SQL shape, the cache key pattern. Fake values only.
- `latency`: when it matters ("LLM call: 2–8 s, streamed").
- `label`: only if the scanned one is unclear; keep ≤ 50 characters.
- `"all": true` when a guard or helper step appears several times and deserves the same note.

Annotate the ingress once in `segments.ingress` (its steps appear in every flow) and middleware once on the node (`role`, `onResponse`) rather than per flow.

## 4. Failure paths

Every `4xx/5xx` in `responses` gets a **Simulate** button that replays the request up to `failsAt` and sends the error back. Make them teach:

- `when`: the cause in plain words ("access token expired or signed with the wrong key", "API key revoked by the account owner").
- `failsAt`: the node that rejects (the scanner fills it for errors it found in guards and services; set it for ones you add).
- Add the important failures the scanner cannot see: upstream timeouts (`502/504` failing at the `ext:*` node), rate limits, `413` at the proxy for oversize uploads, `409` from a unique constraint at `db:main`.

## 5. Flows the scanner cannot see

Add these as new flows with explicit `steps` (see atlas-format.md §5):

- **Deploy** (`kind: "deploy"`, group "Delivery"): developer → repo → CI → registry → target → restart / rollout → migrations. One per environment if they differ.
- **Inbound webhooks** from third parties: the third party is the client; the ingress is the same.
- **Scheduled jobs** not declared in code (cron on the host, EventBridge rules, Cloud Scheduler).
- **Data loads / migrations** run by scripts, if they matter operationally.

## 6. Style

- Write for a developer who knows the language but not this system or its infra.
- Name the real thing: table names, header names, env var *names*, status codes, file paths.
- Prefer cause and effect ("because tokens are verified with the issuer's public key, rotating keys requires a restart") over adjectives ("robust", "secure").
- No secrets, no real customer data, no internal IPs.

## 7. Example

```json
{
  "endpoint": "GET /api/v1/catalog",
  "title": "Load the product catalogue",
  "story": "The storefront downloads the whole catalogue it needs in one ~2 MB response (≈350 KB gzipped). It is built once per catalogue version and region and served from cache; a client that already has it sends If-None-Match and gets 304.",
  "responses": [
    {"status": 304, "description": "Not Modified", "when": "The client's ETag matches the current catalogue version."},
    {"status": 401, "when": "Missing, expired or wrongly signed access token.", "failsAt": "py:app.api.deps"}
  ],
  "annotate": [
    {"match": {"to": "cache:redis", "label": "get"}, "set": {"detail": "Cache-aside: look up `catalog:<region>:<version>`; on a hit the handler returns without touching Postgres.", "data": "key: catalog:eu-west:42"}},
    {"match": {"to": "db:main"}, "set": {"detail": "Only on a cache miss: each section is read through a read-only connection pool, so a slow read never holds a write connection."}, "all": true}
  ]
}
```
