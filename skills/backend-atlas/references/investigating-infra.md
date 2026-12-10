# Investigating the real topology

The scanner hands you evidence; this guide turns evidence into nodes, edges and an `ingress` segment. Work from files, cite them in `refs`, and mark anything implied-but-unseen as `"confidence": "inferred"`.

## Contents
1. Evidence → conclusion
2. Platform recipes (with ingress segments)
3. Network, firewall and TLS
4. The process that runs the app
5. Data stores, secrets, CI/CD
6. Several environments
7. When you cannot tell

---

## 1. Evidence → conclusion

| You see | It means | Model it as |
|---|---|---|
| CI step `rsync`/`scp`/`ssh user@host` + `systemctl restart X` | A long-lived VM (EC2, Droplet, VPS); code copied in place, systemd keeps the process alive | `vm` host (+ `process-manager` systemd, `process` uvicorn/gunicorn); deploy flow in `delivery` |
| `/var/www/...` path on the server | Classic web-server layout; nginx or Apache very likely in front | `reverse-proxy` nginx, **inferred** unless a config is in the repo |
| `aws-actions/amazon-ecr-login` + ECS render/deploy actions, `task-definition*.json` | Container image in ECR, run as ECS tasks | `registry` ECR, `container` task (Fargate if `requiresCompatibilities: FARGATE`), `cluster` ECS service |
| ECS service with no load balancer in repo | Almost always an ALB in front (target group on the container port) | `load-balancer` ALB, **inferred** |
| `logConfiguration.logDriver: awslogs` | Container stdout goes to CloudWatch Logs | `monitoring` CloudWatch (optional node) |
| Task definition `secrets: [...]` / `AWS_SECRETS_MANAGER_*` env / `secretsmanager` boto3 client at boot | Secrets fetched from Secrets Manager / SSM | `secrets` node, edge from the container/app |
| Dockerfile `CMD uvicorn ... --workers N` / `gunicorn -w N -k uvicorn.workers.UvicornWorker` | The app server and its worker count | `process` node with the worker count in `facts` |
| Dockerfile `HEALTHCHECK` / ECS `healthCheck` / ALB health path | Something polls this URL; failures restart or deregister the task | a fact on the container / LB node |
| `serverless.yml`, SAM `template.yaml`, `aws_lambda_function` | Functions behind API Gateway | `api-gateway` + `function` |
| `Procfile`, `render.yaml`, `fly.toml`, `app.json`, `railway.*` | A PaaS router in front of dynos/instances | `load-balancer` "Render/Heroku router" + `container`/`paas` |
| k8s `Deployment` + `Service` + `Ingress` | Cluster with an ingress controller | `load-balancer` (cloud LB), `reverse-proxy` (ingress controller), `cluster`, `container` (pods) |
| nginx `server { listen 443 ssl; proxy_pass http://127.0.0.1:8000; }` | TLS terminates at nginx; nginx forwards to the app port | `reverse-proxy` nginx (confirmed), fact: upstream |
| Terraform `aws_security_group` ingress rules | The firewall rules, verbatim | `firewall` node with the rules in `facts` |
| `aws_db_instance` / `aws_rds_cluster` / `DATABASE_URL` naming `rds.amazonaws.com` (in docs, never paste values) | Managed Postgres/MySQL | relabel `db:main` "PostgreSQL (RDS)" |
| `REDIS_URL`/`CACHE_URL`, `elasticache` in IaC | Shared cache | relabel the cache node, note managed vs self-hosted |
| CORS origins setting, README "frontend", a client SDK folder | Who calls the API | client nodes (`browser`, `desktop`, `mobile`, `partner`) |
| `*_API_URL` env names + an HTTP client module | Outbound calls to that service | the scanner's `ext:*` node — give it a real label and role |
| Two workflows deploying differently (e.g. prod over SSH, staging to ECS) | Two environments with different topologies | `environments` + `env` tags + `ingress@<env>` (section 6) |

## 2. Platform recipes

Each recipe lists the nodes (tier in brackets) and an `ingress` segment. Adapt ids and labels; drop hops you cannot support with evidence or mark them inferred. The segment always ends at the scanned `app` node.

**VM with nginx (EC2, Droplet, VPS)** — nodes: `dns` [edge], `sg` firewall [network], `nginx` reverse-proxy [network or compute], `vm` [compute] grouped with `systemd` process-manager and `uvicorn` process (use a `group` "EC2 instance").

```json
[
 {"from": "web", "to": "dns", "kind": "query", "label": "resolve api host"},
 {"from": "web", "to": "sg", "kind": "request", "label": "HTTPS :443"},
 {"from": "sg", "to": "nginx", "kind": "request", "label": "allowed → TLS terminated", "back": {"label": "encrypt response"}},
 {"from": "nginx", "to": "uvicorn", "kind": "request", "label": "proxy_pass 127.0.0.1:8000"},
 {"from": "uvicorn", "to": "app", "kind": "request", "label": "ASGI call"}
]
```

**ALB + ECS Fargate** — nodes: `dns` [edge], `alb` load-balancer [network], `sg-task` firewall [network], `ecs-service` cluster + `task` container [compute], `uvicorn` process [compute], `ecr` registry [delivery].

```json
[
 {"from": "web", "to": "dns", "kind": "query", "label": "resolve api host"},
 {"from": "web", "to": "alb", "kind": "request", "label": "HTTPS :443 (TLS ends here)"},
 {"from": "alb", "to": "sg-task", "kind": "request", "label": "HTTP :8000 to a healthy target"},
 {"from": "sg-task", "to": "task", "kind": "request", "label": "allowed from ALB SG only"},
 {"from": "task", "to": "uvicorn", "kind": "request", "label": "container port 8000"},
 {"from": "uvicorn", "to": "app", "kind": "request", "label": "ASGI call"}
]
```

**API Gateway + Lambda** — `dns`, `apigw` api-gateway [edge], `lambda` function [compute] (Mangum/serverless-wsgi adapter → `app`). Mention cold starts in the Lambda role.

**Kubernetes** — `dns`, `cloud-lb` load-balancer, `ingress` reverse-proxy (nginx-ingress/traefik), `svc` (kind `load-balancer`, label "Service (ClusterIP)"), `pod` container, process → `app`.

**PaaS (Render, Heroku, Fly, Railway)** — `dns`, `router` load-balancer (the platform's), `dyno`/`instance` container, process → `app`. The platform terminates TLS.

**Serverless containers (Cloud Run, App Runner)** — `dns`, `frontend` load-balancer (Google/AWS managed), `revision` container (autoscaled), process → `app`.

## 3. Network, firewall and TLS

- **Security groups** (AWS): stateful, allow-only, attached to the network interface of an instance, task or LB. Model one `firewall` node per meaningful group (public LB group, app group, DB group) and list rules in `facts` ("in: 443 from 0.0.0.0/0", "in: 8000 from sg-alb"). If the repo has no IaC, the group still exists — add it as inferred with what the deploy implies (SSH deploy ⇒ port 22 open to the CI runner or a bastion).
- **NACLs / VPC**: put a `zone` around the tiers that live inside the VPC (network, compute, data) instead of a node per subnet, unless subnets matter to the story (public LB, private app, isolated DB).
- **Host firewall** (`ufw`, `iptables` in provisioning scripts): a `firewall` node on the VM.
- **TLS**: say in the role of the node that terminates it (LB, nginx, platform router), with the certificate source (ACM, Let's Encrypt/certbot, platform-managed) if known. Hops after termination are plain HTTP inside the network — label them so.
- **WAF / CDN**: only with evidence (CloudFront distribution, Cloudflare config, `aws_wafv2_web_acl`). A CDN for the frontend is not in the API path unless the API host is proxied through it.

## 4. The process that runs the app

- uvicorn alone = one process, one event loop; `--workers N` or gunicorn with N workers = N processes, each with its own memory (per-process caches, connection pools).
- systemd unit / pm2 / supervisor = restarts on crash, captures logs; show as `process-manager` when the deploy uses it.
- Container health checks and graceful shutdown (lifespan hooks) are good `facts`.
- The scanned `lifecycle` flow (startup hook) shows what happens before the first request — link it from the process node's role.

## 5. Data stores, secrets, CI/CD

- Relabel scanned data nodes with what they really are ("PostgreSQL 16 on RDS", "Memcached (optional shared tier)") and explain connection pooling or read/write split in the role if the code shows it (e.g. separate read engine/pool).
- A replica only exists if config or code points reads at a different host. Two pools on one URL is not a replica — say "separate read pool, same database".
- Secrets: one `secrets` node (Secrets Manager / SSM / Vault / platform env) with an edge to where they are loaded (container start, app boot). Never list secret values; listing a few env var *names* in facts is fine.
- CI/CD: `repo` (GitHub) → `ci` (Actions workflow) → `registry` (if images) → target. Add a `deploy` flow per environment; it teaches how code reaches production.
- Observability: CloudWatch, Sentry, Datadog nodes only with evidence; one edge from the app is enough.

## 6. Several environments

When prod and staging differ (common: prod on a VM, staging on containers):

1. `"environments": [{"id": "prod", "label": "Production"}, {"id": "stag", "label": "Staging"}]` (first is the default).
2. Tag environment-specific nodes `"env": ["prod"]`; shared nodes (app code, DB if shared, third parties) stay untagged.
3. Write `segments["ingress@prod"]` and `segments["ingress@stag"]`; keep a plain `ingress` equal to the default so nothing breaks.
4. One deploy flow per environment.
5. Say in `notes` which environment is which and where they differ.

## 7. When you cannot tell

- Prefer asking the user one precise question per unknown that matters (load balancer? DNS provider? TLS terminator?).
- If you cannot ask, add the hop as `"confidence": "inferred"` with the reasoning in `role` ("ECS services are normally fronted by an ALB; none is defined in this repo"), or leave it out if nothing points to it.
- List every inferred node in your final report so the user can confirm or correct it, then update `atlas.json`.
