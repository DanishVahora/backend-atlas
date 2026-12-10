#!/usr/bin/env python3
"""
backend-atlas / scan.py

Static reconnaissance of a backend repository. Writes <out>/scan.json containing:

  inventory  frameworks, dependencies, infra + deploy evidence (Dockerfiles, CI
             workflows, ECS task definitions, compose, Terraform, k8s, nginx,
             systemd, Procfile, PaaS configs), env var NAMES, external services,
             docs worth reading, warnings
  model      an auto-generated architecture model: code nodes (routers, guards,
             services, middleware), data + third-party nodes, edges, one flow per
             API endpoint with a step-by-step trace, lifecycle/job flows, and
             data entities (tables, columns, relations)

build.py merges `model` with the hand-curated <out>/atlas.json and renders the
interactive viewer. Python (FastAPI, Flask, Django) gets deep AST analysis:
mount prefixes, inherited router dependencies, call graph into services, DB
reads/writes per table, SDK calls, raised HTTP errors. Other stacks are handled
by atlas_polyglot.py (routes, entities, imports) when it is present.

Safety: never opens .env files or key material; records env var names only;
redacts public IPs, AWS account ids and token-shaped strings in evidence.

Usage:
  python scan.py <repo> [--out DIR] [--depth 4] [--max-steps 60] [--quiet]
Stdlib only, Python 3.9+.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse

VERSION = "1.0.0"
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

# ════════════════════════════════════════════════════════════════════════════
# Discovery
# ════════════════════════════════════════════════════════════════════════════

SKIP_DIRS = {
    "node_modules", "__pycache__", "site-packages", "bower_components", "Pods",
    "dist", "build", "out", "target", "vendor", "coverage", "htmlcov", "bin", "obj",
    "venv", "virtualenv",
}
KEEP_DOT_DIRS = {
    ".github", ".aws", ".circleci", ".gitlab", ".ebextensions", ".platform",
    ".buildkite", ".do", ".docker", ".devcontainer",
}
TEST_PARTS = {
    "tests", "test", "__tests__", "spec", "specs", "e2e", "testing", "fixtures",
    "__mocks__", "cypress", "playwright",
}
SENSITIVE_EXACT = {
    ".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials", ".netrc",
    ".npmrc", ".pypirc", "secrets.json", "secrets.yaml", "secrets.yml", ".htpasswd",
}
SENSITIVE_SUFFIX = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".crt", ".cer", ".der", ".kdbx")
SAFE_ENV_SUFFIX = (".example", ".sample", ".template", ".dist", ".defaults", ".tmpl")


def is_sensitive(name: str) -> bool:
    n = name.lower()
    if n in SENSITIVE_EXACT:
        return True
    if n.startswith(".env.") and not n.endswith(SAFE_ENV_SUFFIX):
        return True
    return n.endswith(SENSITIVE_SUFFIX)


def discover(root: Path, limit: int = 80000):
    files, truncated = [], False
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        kept = []
        for dn in dirnames:
            if dn.startswith(".") and dn not in KEEP_DOT_DIRS:
                continue
            if dn in SKIP_DIRS:
                continue
            try:
                if (d / dn / "pyvenv.cfg").is_file():
                    continue
            except OSError:
                continue
            kept.append(dn)
        dirnames[:] = sorted(kept)
        for fn in sorted(filenames):
            if is_sensitive(fn):
                continue
            files.append(d / fn)
            if len(files) >= limit:
                return files, True
    return files, truncated


def relp(root: Path, p: Path) -> str:
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.as_posix()


def is_test(rel: str) -> bool:
    parts = rel.lower().split("/")
    if any(p in TEST_PARTS for p in parts[:-1]):
        return True
    name = parts[-1]
    return name.startswith("test_") or name == "conftest.py" or name.endswith((
        "_test.py", ".test.js", ".test.ts", ".test.tsx", ".spec.js", ".spec.ts", ".spec.tsx",
        "_test.go", "test.java", "tests.cs", "_spec.rb",
    ))


def read_text(p: Path, limit: int = 2_000_000) -> str:
    try:
        if p.stat().st_size > limit:
            return ""
        return p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""


# ════════════════════════════════════════════════════════════════════════════
# Text helpers
# ════════════════════════════════════════════════════════════════════════════

def first_para(doc, limit: int = 420) -> str:
    if not doc:
        return ""
    para = re.split(r"\n\s*\n", str(doc).strip(), maxsplit=1)[0]
    para = re.sub(r"\s+", " ", para).strip()
    return para[: limit - 1] + "…" if len(para) > limit else para


def humanize(name: str) -> str:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name or "").replace("_", " ").replace("-", " ")
    s = re.sub(r"\s+", " ", s).strip()
    return (s[:1].upper() + s[1:]) if s else (name or "")


def slugify(s: str) -> str:
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", (s or "").lower())).strip("-") or "x"


def short(s: str, n: int = 60) -> str:
    s = re.sub(r"\s+", " ", s or "").strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def unparse(node, n: int = 80) -> str:
    try:
        return short(ast.unparse(node), n)
    except Exception:
        return ""


IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def redact(s):
    if not isinstance(s, str):
        return s

    def ip(mo):
        nums = [int(g) for g in mo.groups()]
        if any(x > 255 for x in nums):
            return mo.group(0)
        a, b = nums[0], nums[1]
        if a in (0, 10, 127) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254):
            return mo.group(0)
        return "<public-ip>"

    s = IPV4_RE.sub(ip, s)
    s = re.sub(r"(arn:aws[\w-]*:[\w-]*:[\w-]*:)\d{12}", r"\1<account-id>", s)
    s = re.sub(r"\b\d{12}(\.dkr\.ecr\.)", r"<account-id>\1", s)
    s = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "<aws-access-key>", s)
    s = re.sub(r"\b(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{10,}\b", "<api-key>", s)
    s = re.sub(r"\bsk-[A-Za-z0-9_-]{20,}\b", "<api-key>", s)
    s = re.sub(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "<github-token>", s)
    s = re.sub(r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b", "<slack-token>", s)
    return s


def redact_deep(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, list):
        return [redact_deep(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_deep(v) for k, v in obj.items()}
    return obj


# ════════════════════════════════════════════════════════════════════════════
# Manifests and dependencies
# ════════════════════════════════════════════════════════════════════════════

def _py_dep_name(spec: str) -> str:
    spec = spec.split("#")[0].strip()
    if not spec or spec.startswith(("-", "git+", "http:", "https:", "file:")):
        return ""
    return re.split(r"[\s\[<>=!~;@(]", spec, maxsplit=1)[0].strip().lower().replace("_", "-")


def parse_manifests(root: Path, files):
    deps = defaultdict(set)
    managers = set()
    for p in files:
        n = p.name.lower()
        rel = relp(root, p)
        if is_test(rel):
            continue
        try:
            if (n.startswith("requirements") and n.endswith((".txt", ".in"))) or n == "requirements.txt":
                for line in read_text(p).splitlines():
                    d = _py_dep_name(line)
                    if d:
                        deps["python"].add(d)
                managers.add("pip")
            elif n == "pyproject.toml":
                txt = read_text(p)
                data = None
                try:
                    import tomllib  # type: ignore
                    data = tomllib.loads(txt)
                except Exception:
                    data = None
                if data:
                    proj = data.get("project") or {}
                    for d in proj.get("dependencies") or []:
                        nm = _py_dep_name(d)
                        if nm:
                            deps["python"].add(nm)
                    for group in (proj.get("optional-dependencies") or {}).values():
                        for d in group or []:
                            nm = _py_dep_name(d)
                            if nm:
                                deps["python"].add(nm)
                    poetry = (data.get("tool") or {}).get("poetry") or {}
                    for k in (poetry.get("dependencies") or {}):
                        if k.lower() != "python":
                            deps["python"].add(k.lower().replace("_", "-"))
                    if poetry:
                        managers.add("poetry")
                else:
                    for mo in re.finditer(r'^\s*"([A-Za-z0-9_.\-]+)[^"]*"\s*,?\s*$', txt, re.M):
                        deps["python"].add(mo.group(1).lower().replace("_", "-"))
                managers.add("pyproject")
            elif n == "pipfile":
                sect = None
                for line in read_text(p).splitlines():
                    s = line.strip()
                    if s.startswith("["):
                        sect = s
                        continue
                    if sect in ("[packages]", "[dev-packages]") and "=" in s:
                        deps["python"].add(s.split("=")[0].strip().strip('"').lower())
                managers.add("pipenv")
            elif n == "package.json":
                try:
                    data = json.loads(read_text(p))
                except Exception:
                    continue
                for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                    for k in (data.get(key) or {}):
                        deps["node"].add(k)
                managers.add("npm")
            elif n == "go.mod":
                for mo in re.finditer(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-/]+)\s+v[\d.]", read_text(p), re.M):
                    deps["go"].add(mo.group(1))
                managers.add("go")
            elif n == "pom.xml":
                for mo in re.finditer(r"<artifactId>([^<]+)</artifactId>", read_text(p)):
                    deps["java"].add(mo.group(1).strip())
                managers.add("maven")
            elif n in ("build.gradle", "build.gradle.kts"):
                for mo in re.finditer(r"""(?:implementation|api|compile|runtimeOnly)\s*\(?\s*['"]([\w.\-]+):([\w.\-]+)""", read_text(p)):
                    deps["java"].add(mo.group(2))
                managers.add("gradle")
            elif n == "gemfile":
                for mo in re.finditer(r"""^\s*gem\s+['"]([\w\-]+)""", read_text(p), re.M):
                    deps["ruby"].add(mo.group(1))
                managers.add("bundler")
            elif n == "composer.json":
                try:
                    data = json.loads(read_text(p))
                    for k in (data.get("require") or {}):
                        deps["php"].add(k)
                except Exception:
                    pass
                managers.add("composer")
            elif n.endswith(".csproj"):
                for mo in re.finditer(r'PackageReference\s+Include="([^"]+)"', read_text(p)):
                    deps["dotnet"].add(mo.group(1))
                managers.add("nuget")
            elif n == "cargo.toml":
                sect = None
                for line in read_text(p).splitlines():
                    s = line.strip()
                    if s.startswith("["):
                        sect = s
                        continue
                    if sect and "dependencies" in sect and "=" in s:
                        deps["rust"].add(s.split("=")[0].strip())
                managers.add("cargo")
        except Exception:
            continue
    return {k: sorted(v) for k, v in deps.items() if v}, sorted(managers)


FRAMEWORK_DEPS = {
    "python": {"fastapi": "fastapi", "flask": "flask", "django": "django", "djangorestframework": "django-rest-framework",
               "starlette": "starlette", "litestar": "litestar", "sanic": "sanic", "quart": "quart", "falcon": "falcon",
               "tornado": "tornado", "aiohttp": "aiohttp", "celery": "celery", "sqlalchemy": "sqlalchemy",
               "alembic": "alembic", "sqlmodel": "sqlmodel", "strawberry-graphql": "graphql", "graphene": "graphql",
               "ariadne": "graphql", "uvicorn": "uvicorn", "gunicorn": "gunicorn", "pydantic": "pydantic"},
    "node": {"express": "express", "@nestjs/core": "nestjs", "fastify": "fastify", "koa": "koa", "hono": "hono",
             "next": "nextjs", "@hapi/hapi": "hapi", "@apollo/server": "graphql", "apollo-server": "graphql",
             "graphql-yoga": "graphql", "@trpc/server": "trpc", "prisma": "prisma", "@prisma/client": "prisma",
             "typeorm": "typeorm", "sequelize": "sequelize", "mongoose": "mongoose", "drizzle-orm": "drizzle",
             "bullmq": "bullmq", "socket.io": "socket.io"},
    "go": {"github.com/gin-gonic/gin": "gin", "github.com/labstack/echo": "echo", "github.com/go-chi/chi": "chi",
           "github.com/gorilla/mux": "gorilla", "github.com/gofiber/fiber": "fiber"},
    "java": {"spring-boot-starter-web": "spring", "spring-boot-starter-webflux": "spring", "quarkus-resteasy": "quarkus"},
    "ruby": {"rails": "rails", "sinatra": "sinatra", "sidekiq": "sidekiq"},
    "php": {"laravel/framework": "laravel", "symfony/framework-bundle": "symfony"},
    "rust": {"actix-web": "actix", "axum": "axum", "rocket": "rocket"},
}


def detect_frameworks(deps):
    found = set()
    for eco, table in FRAMEWORK_DEPS.items():
        names = deps.get(eco, [])
        for d in names:
            for key, fw in table.items():
                if d == key or (eco == "go" and d.startswith(key)) or (eco == "dotnet"):
                    found.add(fw)
    if any(d.lower().startswith("microsoft.aspnetcore") for d in deps.get("dotnet", [])):
        found.add("aspnet")
    return sorted(found)


DB_ENGINE_DEPS = [
    ("PostgreSQL", {"asyncpg", "psycopg", "psycopg2", "psycopg2-binary", "pg8000", "psycopg-binary", "pg", "postgres",
                    "@neondatabase/serverless", "pgx", "org.postgresql", "postgresql", "npgsql"}),
    ("MySQL", {"aiomysql", "pymysql", "mysqlclient", "asyncmy", "mysql2", "mysql", "mysql-connector-java", "mariadb"}),
    ("SQLite", {"aiosqlite", "sqlite3", "better-sqlite3"}),
    ("SQL Server", {"pyodbc", "aioodbc", "mssql", "tedious"}),
    ("Oracle", {"oracledb", "cx-oracle"}),
]


def detect_db_engine(deps):
    flat = set()
    for v in deps.values():
        flat.update(x.lower() for x in v)
    for label, names in DB_ENGINE_DEPS:
        if flat & names or any(any(n in d for n in ("jackc/pgx", "lib/pq")) for d in deps.get("go", [])) and label == "PostgreSQL":
            return label
    return None


# ════════════════════════════════════════════════════════════════════════════
# External SDK catalogue
# ════════════════════════════════════════════════════════════════════════════

def _d(id_, label, kind, tier="external"):
    return {"id": id_, "label": label, "kind": kind, "tier": tier}


HTTP_FAMILY = {"family": "http"}
SDK_PREFIXES = [
    ("httpx", HTTP_FAMILY), ("requests", HTTP_FAMILY), ("aiohttp", HTTP_FAMILY), ("urllib3", HTTP_FAMILY),
    ("urllib.request", HTTP_FAMILY),
    ("openai", _d("ext:openai", "OpenAI API", "llm")),
    ("anthropic", _d("ext:anthropic", "Anthropic API", "llm")),
    ("google.genai", _d("ext:google-genai", "Google Gen AI (Gemini)", "llm")),
    ("google.generativeai", _d("ext:google-genai", "Google Gen AI (Gemini)", "llm")),
    ("vertexai", _d("ext:vertex-ai", "Vertex AI", "llm")),
    ("google.cloud.aiplatform", _d("ext:vertex-ai", "Vertex AI", "llm")),
    ("google.cloud.speech", _d("ext:google-speech", "Google Speech-to-Text", "external")),
    ("google.cloud.speech_v2", _d("ext:google-speech", "Google Speech-to-Text", "external")),
    ("google.cloud.texttospeech", _d("ext:google-tts", "Google Text-to-Speech", "external")),
    ("google.cloud.vision", _d("ext:google-vision", "Google Cloud Vision", "external")),
    ("google.cloud.translate", _d("ext:google-translate", "Google Translate", "external")),
    ("google.cloud.storage", _d("store:gcs", "Google Cloud Storage", "storage", "data")),
    ("google.cloud.pubsub", _d("queue:pubsub", "Google Pub/Sub", "queue", "data")),
    ("google.cloud.firestore", _d("db:firestore", "Firestore", "nosql", "data")),
    ("google.cloud.bigquery", _d("db:bigquery", "BigQuery", "database", "data")),
    ("google.cloud.secretmanager", _d("ext:gcp-secret-manager", "GCP Secret Manager", "secrets")),
    ("google.cloud.kms", _d("ext:gcp-kms", "Cloud KMS", "kms")),
    ("azure.storage.blob", _d("store:azure-blob", "Azure Blob Storage", "storage", "data")),
    ("azure.servicebus", _d("queue:azure-servicebus", "Azure Service Bus", "queue", "data")),
    ("azure.keyvault", _d("ext:azure-keyvault", "Azure Key Vault", "secrets")),
    ("stripe", _d("ext:stripe", "Stripe", "payment")),
    ("braintree", _d("ext:braintree", "Braintree", "payment")),
    ("paypalrestsdk", _d("ext:paypal", "PayPal", "payment")),
    ("twilio", _d("ext:twilio", "Twilio", "sms")),
    ("vonage", _d("ext:vonage", "Vonage", "sms")),
    ("sendgrid", _d("ext:sendgrid", "SendGrid", "email")),
    ("resend", _d("ext:resend", "Resend", "email")),
    ("postmarker", _d("ext:postmark", "Postmark", "email")),
    ("mailchimp_transactional", _d("ext:mandrill", "Mailchimp Transactional", "email")),
    ("smtplib", _d("ext:smtp", "SMTP server", "email")),
    ("emails", _d("ext:smtp", "SMTP server", "email")),
    ("fastapi_mail", _d("ext:smtp", "SMTP server", "email")),
    ("flask_mail", _d("ext:smtp", "SMTP server", "email")),
    ("aiosmtplib", _d("ext:smtp", "SMTP server", "email")),
    ("redis", _d("cache:redis", "Redis", "cache", "data")),
    ("aioredis", _d("cache:redis", "Redis", "cache", "data")),
    ("pymemcache", _d("cache:memcached", "Memcached", "cache", "data")),
    ("aiomcache", _d("cache:memcached", "Memcached", "cache", "data")),
    ("pylibmc", _d("cache:memcached", "Memcached", "cache", "data")),
    ("memcache", _d("cache:memcached", "Memcached", "cache", "data")),
    ("pymongo", _d("db:mongodb", "MongoDB", "nosql", "data")),
    ("motor", _d("db:mongodb", "MongoDB", "nosql", "data")),
    ("beanie", _d("db:mongodb", "MongoDB", "nosql", "data")),
    ("elasticsearch", _d("search:elasticsearch", "Elasticsearch", "search", "data")),
    ("opensearchpy", _d("search:opensearch", "OpenSearch", "search", "data")),
    ("meilisearch", _d("search:meilisearch", "Meilisearch", "search", "data")),
    ("typesense", _d("search:typesense", "Typesense", "search", "data")),
    ("pika", _d("queue:rabbitmq", "RabbitMQ", "queue", "data")),
    ("aio_pika", _d("queue:rabbitmq", "RabbitMQ", "queue", "data")),
    ("kafka", _d("queue:kafka", "Kafka", "queue", "data")),
    ("aiokafka", _d("queue:kafka", "Kafka", "queue", "data")),
    ("confluent_kafka", _d("queue:kafka", "Kafka", "queue", "data")),
    ("nats", _d("queue:nats", "NATS", "queue", "data")),
    ("sentry_sdk", _d("ext:sentry", "Sentry", "monitoring")),
    ("datadog", _d("ext:datadog", "Datadog", "monitoring")),
    ("newrelic", _d("ext:newrelic", "New Relic", "monitoring")),
    ("posthog", _d("ext:posthog", "PostHog", "analytics")),
    ("mixpanel", _d("ext:mixpanel", "Mixpanel", "analytics")),
    ("analytics", _d("ext:segment", "Segment", "analytics")),
    ("firebase_admin", _d("ext:firebase", "Firebase", "external")),
    ("supabase", _d("ext:supabase", "Supabase", "database")),
    ("pinecone", _d("db:pinecone", "Pinecone", "vector", "data")),
    ("qdrant_client", _d("db:qdrant", "Qdrant", "vector", "data")),
    ("weaviate", _d("db:weaviate", "Weaviate", "vector", "data")),
    ("chromadb", _d("db:chroma", "Chroma", "vector", "data")),
    ("slack_sdk", _d("ext:slack", "Slack", "external")),
    ("cohere", _d("ext:cohere", "Cohere", "llm")),
    ("mistralai", _d("ext:mistral", "Mistral", "llm")),
    ("groq", _d("ext:groq", "Groq", "llm")),
    ("replicate", _d("ext:replicate", "Replicate", "llm")),
    ("litellm", _d("ext:litellm", "LLM providers (LiteLLM)", "llm")),
    ("huggingface_hub", _d("ext:huggingface", "Hugging Face", "llm")),
    ("deepgram", _d("ext:deepgram", "Deepgram", "external")),
    ("assemblyai", _d("ext:assemblyai", "AssemblyAI", "external")),
    ("elevenlabs", _d("ext:elevenlabs", "ElevenLabs", "external")),
    ("auth0", _d("ext:auth0", "Auth0", "auth-provider")),
]
SDK_PREFIXES.sort(key=lambda kv: -len(kv[0]))

AWS_SERVICES = {
    "s3": ("store:s3", "Amazon S3", "storage", "data"),
    "ses": ("ext:aws-ses", "Amazon SES", "email", "external"),
    "sesv2": ("ext:aws-ses", "Amazon SES", "email", "external"),
    "sqs": ("queue:sqs", "Amazon SQS", "queue", "data"),
    "sns": ("ext:aws-sns", "Amazon SNS", "external", "external"),
    "kms": ("ext:aws-kms", "AWS KMS", "kms", "external"),
    "secretsmanager": ("ext:aws-secrets-manager", "AWS Secrets Manager", "secrets", "external"),
    "ssm": ("ext:aws-ssm", "AWS SSM Parameter Store", "secrets", "external"),
    "lambda": ("ext:aws-lambda", "AWS Lambda", "function", "external"),
    "dynamodb": ("db:dynamodb", "Amazon DynamoDB", "nosql", "data"),
    "cognito-idp": ("ext:aws-cognito", "Amazon Cognito", "auth-provider", "external"),
    "textract": ("ext:aws-textract", "Amazon Textract", "external", "external"),
    "rekognition": ("ext:aws-rekognition", "Amazon Rekognition", "external", "external"),
    "comprehend": ("ext:aws-comprehend", "Amazon Comprehend", "external", "external"),
    "comprehendmedical": ("ext:aws-comprehend-medical", "Amazon Comprehend Medical", "external", "external"),
    "transcribe": ("ext:aws-transcribe", "Amazon Transcribe", "external", "external"),
    "polly": ("ext:aws-polly", "Amazon Polly", "external", "external"),
    "translate": ("ext:aws-translate", "Amazon Translate", "external", "external"),
    "bedrock-runtime": ("ext:aws-bedrock", "Amazon Bedrock", "llm", "external"),
    "bedrock": ("ext:aws-bedrock", "Amazon Bedrock", "llm", "external"),
    "logs": ("ext:aws-cloudwatch-logs", "CloudWatch Logs", "monitoring", "external"),
    "cloudwatch": ("ext:aws-cloudwatch", "Amazon CloudWatch", "monitoring", "external"),
    "events": ("ext:aws-eventbridge", "Amazon EventBridge", "queue", "external"),
    "scheduler": ("ext:aws-scheduler", "EventBridge Scheduler", "scheduler", "external"),
    "stepfunctions": ("ext:aws-step-functions", "AWS Step Functions", "external", "external"),
    "kinesis": ("queue:kinesis", "Amazon Kinesis", "queue", "data"),
    "firehose": ("queue:firehose", "Amazon Data Firehose", "queue", "data"),
    "sts": ("ext:aws-sts", "AWS STS", "auth-provider", "external"),
    "elasticache": ("ext:aws-elasticache-api", "ElastiCache API", "external", "external"),
}

HTTP_KIND_HINTS = [
    (("openrouter", "openai", "anthropic", "gemini", "vertex", "llm", "gpt", "claude", "mistral", "groq", "ollama", "bedrock"), "llm"),
    (("mail", "smtp", "ses", "sendgrid", "postmark", "mailgun"), "email"),
    (("sms", "twilio", "vonage", "plivo"), "sms"),
    (("stripe", "payment", "billing", "paypal", "braintree", "checkout"), "payment"),
    (("auth0", "cognito", "okta", "keycloak", "oauth", "identity", "sso"), "auth-provider"),
    (("sentry", "datadog", "newrelic", "logtail", "honeycomb"), "monitoring"),
    (("slack", "discord", "webhook"), "external"),
]

FACTORY_NAMES = {
    "Client", "AsyncClient", "Session", "ClientSession", "client", "resource", "Redis", "StrictRedis", "from_url",
    "OpenAI", "AsyncOpenAI", "AzureOpenAI", "Anthropic", "AsyncAnthropic", "HashClient", "PooledClient",
    "Timeout", "Limits", "Config", "Credentials", "GenerativeModel", "configure", "SpeechClient", "SpeechAsyncClient",
    "MongoClient", "AsyncIOMotorClient", "Elasticsearch", "AsyncElasticsearch", "KafkaProducer", "AIOKafkaProducer",
    "KafkaConsumer", "AIOKafkaConsumer", "BlockingConnection", "connect_robust", "connect", "Pinecone", "QdrantClient",
    "SendGridAPIClient", "WebClient", "AsyncWebClient", "HTTPAdapter", "Retry", "BasicAuth", "TCPConnector",
    "ClientTimeout", "Mail", "Email", "Attachment", "Content", "Part", "GenerateContentConfig", "Base",
    "BlobServiceClient", "ServiceBusClient", "storage", "Vonage",
}

SQLA_STMT = {"select", "insert", "update", "delete", "text", "union", "exists", "values", "upsert"}
DB_WRITE_OPS = {"add", "add_all", "delete", "merge", "commit", "flush", "bulk_save_objects", "bulk_insert_mappings",
                "bulk_update_mappings", "create", "bulk_create", "bulk_update", "update", "get_or_create",
                "update_or_create", "save", "insert", "insert_one", "insert_many", "update_one", "update_many",
                "delete_one", "delete_many", "replace_one"}
DB_READ_OPS = {"execute", "exec", "scalar", "scalars", "scalar_one", "scalar_one_or_none", "get", "get_one", "query", "stream",
               "stream_scalars", "refresh", "filter", "all", "first", "last", "exclude", "values", "values_list",
               "count", "exists", "aggregate", "annotate", "order_by", "select_related", "prefetch_related",
               "find", "find_one", "aggregate", "count_documents", "distinct", "raw", "fetch", "fetchrow", "fetchval"}
SESSION_NAME_RE = re.compile(r"(^|_)(db|session|sess|conn|connection|tx|uow|cursor)(_|$)|session", re.I)
DJANGO_WRITE = {"create", "bulk_create", "bulk_update", "update", "delete", "get_or_create", "update_or_create",
                "save", "insert", "upsert"}
SQL_TABLE_RE = re.compile(r"\b(?:from|join|into|update|table)\s+\"?([a-zA-Z_][\w.]*)\"?", re.I)
SQL_VERB_RE = re.compile(r"^\s*(select|insert|update|delete|with|upsert|merge|copy|create|alter|drop)\b", re.I)

HTTP_REASONS = {
    200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 301: "Moved Permanently", 302: "Found",
    304: "Not Modified", 400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 406: "Not Acceptable", 408: "Request Timeout", 409: "Conflict",
    410: "Gone", 412: "Precondition Failed", 413: "Payload Too Large", 415: "Unsupported Media Type",
    422: "Unprocessable Entity", 423: "Locked", 424: "Failed Dependency", 425: "Too Early",
    428: "Precondition Required", 429: "Too Many Requests", 500: "Internal Server Error", 501: "Not Implemented",
    502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout",
}

KNOWN_MIDDLEWARE = {
    "CORSMiddleware": "Adds CORS headers and answers browser preflight (OPTIONS) requests.",
    "GZipMiddleware": "Compresses response bodies when the client sends Accept-Encoding: gzip.",
    "TrustedHostMiddleware": "Rejects requests whose Host header is not on the allow-list.",
    "HTTPSRedirectMiddleware": "Redirects plain-HTTP requests to HTTPS.",
    "SessionMiddleware": "Signs and reads a cookie-based session.",
    "ProxyHeadersMiddleware": "Trusts X-Forwarded-* headers from a proxy in front of the app.",
    "BaseHTTPMiddleware": "Custom middleware wrapping every request.",
    "AuthenticationMiddleware": "Resolves the user from credentials before routing.",
}
HTTP_ONLY_MIDDLEWARE = {"CORSMiddleware", "GZipMiddleware", "TrustedHostMiddleware", "SessionMiddleware"}


def sdk_for_dotted(dotted: str):
    for prefix, desc in SDK_PREFIXES:
        if dotted == prefix or dotted.startswith(prefix + "."):
            return desc
    root = dotted.split(".")[0]
    if root in ("boto3", "aioboto3", "aiobotocore", "botocore"):
        return {"family": "aws"}
    return None


def aws_desc(service):
    if not service:
        return _d("ext:aws", "AWS", "external")
    s = str(service).lower()
    if s in AWS_SERVICES:
        i, l, k, t = AWS_SERVICES[s]
        return _d(i, l, k, t)
    return _d("ext:aws-" + slugify(s), "AWS " + s, "external")


def first_str_arg(call: ast.Call, kw: str = None):
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    for k in call.keywords or []:
        if kw and k.arg == kw and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str):
            return k.value.value
    return None


def kw_value(call: ast.Call, name: str):
    for k in call.keywords or []:
        if k.arg == name:
            return k.value
    return None


def const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def status_from(node):
    """HTTP status from an int literal or a name like status.HTTP_404_NOT_FOUND."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    txt = unparse(node, 120)
    mo = re.search(r"HTTP_(\d{3})", txt)
    if mo:
        return int(mo.group(1))
    mo = re.search(r"\b([1-5]\d\d)\b", txt)
    return int(mo.group(1)) if mo else None


def str_from(node):
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            else:
                parts.append("{…}")
        return "".join(parts)
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            ks = const_str(k)
            if ks in ("message", "detail", "error", "code", "reason"):
                s = str_from(v)
                if s:
                    return s
    return None


# ════════════════════════════════════════════════════════════════════════════
# Python index + resolver
# ════════════════════════════════════════════════════════════════════════════

class PyModule:
    def __init__(self, name, path, rel, tree, is_pkg, test):
        self.name = name
        self.path = path
        self.rel = rel
        self.tree = tree
        self.is_pkg = is_pkg
        self.test = test
        self.imports = {}
        self.funcs = {}
        self.classes = {}
        self.assigns = {}
        self.global_assigns = defaultdict(list)
        self.doc = first_para(ast.get_docstring(tree))

    def __repr__(self):
        return "<PyModule %s>" % self.name


def module_names_for(root: Path, path: Path):
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    is_pkg = parts[-1] == "__init__"
    if is_pkg:
        parts = parts[:-1]
    names = []
    chain, d = [], path.parent
    while d != root and (d / "__init__.py").exists():
        chain.insert(0, d.name)
        d = d.parent
    leaf = [] if is_pkg else [path.stem]
    if chain or leaf:
        names.append(".".join(chain + leaf))
    if parts:
        names.append(".".join(parts))
        if parts[0] in ("src", "lib", "python") and len(parts) > 1:
            names.append(".".join(parts[1:]))
    seen, out = set(), []
    for n in names:
        if n and n not in seen and all(seg.isidentifier() for seg in n.split(".")):
            seen.add(n)
            out.append(n)
    return out, is_pkg


def resolve_relative(m: PyModule, module, level: int):
    if not level:
        return module or ""
    base = m.name.split(".")
    if not m.is_pkg:
        base = base[:-1]
    if level > 1:
        base = base[: len(base) - (level - 1)] if level - 1 <= len(base) else []
    if module:
        base = base + module.split(".")
    return ".".join(base)


def index_module(m: PyModule):
    for node in m.tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            m.funcs[node.name] = node
        elif isinstance(node, ast.ClassDef):
            m.classes[node.name] = node
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    m.assigns[t.id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            m.assigns[node.target.id] = node.value if node.value is not None else ast.Constant(value=None)
        elif isinstance(node, (ast.If, ast.Try)):
            # definitions guarded by `if TYPE_CHECKING` / try-import fallbacks
            for sub in ast.walk(node):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name not in m.funcs:
                    m.funcs[sub.name] = sub
                elif isinstance(sub, ast.ClassDef) and sub.name not in m.classes:
                    m.classes[sub.name] = sub
    for node in ast.walk(m.tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    m.imports[a.asname] = a.name
                else:
                    root_name = a.name.split(".")[0]
                    m.imports.setdefault(root_name, root_name)
        elif isinstance(node, ast.ImportFrom):
            base = resolve_relative(m, node.module, node.level or 0)
            for a in node.names:
                if a.name == "*":
                    continue
                m.imports[a.asname or a.name] = (base + "." + a.name) if base else a.name
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            globs = set()
            for sub in ast.walk(node):
                if isinstance(sub, ast.Global):
                    globs.update(sub.names)
            if globs:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assign):
                        for t in sub.targets:
                            if isinstance(t, ast.Name) and t.id in globs:
                                m.global_assigns[t.id].append(sub.value)


class Resolver:
    """Resolves names/expressions in a module to targets:
    ("mod", M) ("func", M, name) ("class", M, name) ("method", M, cls, name) ("var", M, name)
    ("inst", M, cls) ("self", M, cls) ("ext", dotted) ("sdk", desc) ("sdkop", desc, op)
    ("session",) ("dbop", op) ("sessionmaker",) ("engine",)
    """

    def __init__(self, index):
        self.index = index
        self.top = {n.split(".")[0] for n in index}
        self._dot = {}
        self._var = {}
        self._ret = {}
        self._attr = {}
        self._busy = set()

    # -- dotted names ------------------------------------------------------
    def dotted(self, dotted: str, depth: int = 0):
        if not dotted or depth > 8:
            return None
        if dotted in self._dot:
            return self._dot[dotted]
        self._dot[dotted] = None  # cycle guard
        res = self._dotted(dotted, depth)
        self._dot[dotted] = res
        return res

    def _dotted(self, dotted, depth):
        root = dotted.split(".")[0]
        if root not in self.top:
            return ("ext", dotted)
        if dotted in self.index:
            return ("mod", self.index[dotted])
        parts = dotted.split(".")
        for i in range(len(parts) - 1, 0, -1):
            head = ".".join(parts[:i])
            m = self.index.get(head)
            if m is not None:
                return self.member(m, parts[i:], depth + 1)
        return None

    def member(self, m: PyModule, rest, depth: int = 0):
        if not rest or depth > 8:
            return ("mod", m) if not rest else None
        name, tail = rest[0], rest[1:]
        if name in m.funcs and not tail:
            return ("func", m, name)
        if name in m.classes:
            if not tail:
                return ("class", m, name)
            if len(tail) == 1 and self.find_method(m, name, tail[0]):
                return ("method", m, name, tail[0])
            return None
        if name in m.imports:
            target = m.imports[name] + ("." + ".".join(tail) if tail else "")
            return self.dotted(target, depth + 1)
        sub = m.name + "." + name
        if sub in self.index:
            return self.member(self.index[sub], tail, depth + 1) if tail else ("mod", self.index[sub])
        if name in m.assigns and not tail:
            return self.var_type(m, name) or ("var", m, name)
        return None

    # -- classes -------------------------------------------------------------
    def find_method(self, m: PyModule, cls: str, name: str, depth: int = 0):
        """Returns (def, owner_module, owner_class) for a method, searching in-repo bases."""
        if depth > 5:
            return None
        cdef = m.classes.get(cls)
        if cdef is None:
            return None
        for stmt in cdef.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == name:
                return (stmt, m, cls)
        for base in cdef.bases:
            b = self.expr(m, base)
            if b and b[0] == "class":
                r = self.find_method(b[1], b[2], name, depth + 1)
                if r:
                    return r
        return None

    def class_bases(self, m: PyModule, cls: str, depth: int = 0):
        """Dotted/simple names of all bases (in-repo resolved recursively)."""
        out = []
        cdef = m.classes.get(cls)
        if cdef is None or depth > 6:
            return out
        for base in cdef.bases:
            b = self.expr(m, base)
            if b and b[0] == "class":
                out.append(b[2])
                out.extend(self.class_bases(b[1], b[2], depth + 1))
            elif b and b[0] == "ext":
                out.append(b[1])
            else:
                out.append(unparse(base, 60))
        return out

    def attr_type(self, m: PyModule, cls: str, attr: str):
        key = (m.name, cls, attr)
        if key in self._attr:
            return self._attr[key]
        self._attr[key] = None
        cdef = m.classes.get(cls)
        res = None
        if cdef is not None:
            for stmt in cdef.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == attr:
                    res = self.annotation_type(m, stmt.annotation)
                    if res is None and stmt.value is not None:
                        res = self.expr(m, stmt.value)
            if res is None:
                for meth in cdef.body:
                    if not isinstance(meth, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    scope = self.param_scope(m, meth, cls)
                    for sub in ast.walk(meth):
                        if isinstance(sub, (ast.Assign, ast.AnnAssign)):
                            targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                            for t in targets:
                                if (isinstance(t, ast.Attribute) and t.attr == attr and isinstance(t.value, ast.Name)
                                        and t.value.id == "self" and sub.value is not None):
                                    r = self.expr(m, sub.value, scope)
                                    if r and r[0] in ("inst", "sdk", "session", "sessionmaker", "engine", "mod"):
                                        res = r
                                        break
                        if res:
                            break
                    if res:
                        break
        self._attr[key] = res
        return res

    # -- variables and return types -------------------------------------------
    def var_type(self, m: PyModule, name: str):
        key = (m.name, name)
        if key in self._var:
            return self._var[key]
        self._var[key] = None
        res = None
        val = m.assigns.get(name)
        if val is not None:
            res = self.expr(m, val)
        if (res is None or res[0] in ("var",)) and name in m.global_assigns:
            for v in m.global_assigns[name]:
                r = self.expr(m, v)
                if r and r[0] in ("inst", "sdk", "session", "sessionmaker", "engine"):
                    res = r
                    break
        if res is not None and res[0] not in ("inst", "sdk", "session", "sessionmaker", "engine", "mod", "func", "class", "ext", "method"):
            res = None
        self._var[key] = res
        return res

    def annotation_type(self, m: PyModule, ann):
        if ann is None:
            return None
        if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
            try:
                ann = ast.parse(ann.value, mode="eval").body
            except SyntaxError:
                return None
        if isinstance(ann, ast.Subscript):
            base = unparse(ann.value, 60)
            if base.split(".")[-1] in ("Annotated", "Optional"):
                inner = ann.slice
                if isinstance(inner, ast.Tuple) and inner.elts:
                    inner = inner.elts[0]
                return self.annotation_type(m, inner)
            return None
        if isinstance(ann, ast.BinOp):  # X | None
            return self.annotation_type(m, ann.left) or self.annotation_type(m, ann.right)
        t = self.expr(m, ann)
        if t is None:
            return None
        if t[0] == "class":
            return ("inst", t[1], t[2])
        if t[0] == "ext":
            d = t[1]
            last = d.split(".")[-1]
            if last in ("AsyncSession", "Session", "AsyncConnection", "Connection") and "sqlalchemy" in d:
                return ("session",)
            if last == "BackgroundTasks":
                return ("bgtasks",)
            sdk = sdk_for_dotted(d)
            if sdk:
                return ("sdk", sdk)
        return None

    def func_return_type(self, m: PyModule, fn):
        key = (m.name, id(fn))
        if key in self._ret:
            return self._ret[key]
        if key in self._busy:
            return None
        self._busy.add(key)
        res = None
        try:
            if fn.returns is not None:
                r = self.annotation_type(m, fn.returns)
                if r and r[0] in ("inst", "session", "sdk"):
                    res = r
                elif r is None:
                    txt = unparse(fn.returns, 120)
                    if re.search(r"\b(Async)?Session\b", txt):
                        res = ("session",)
            if res is None:
                scope = self.param_scope(m, fn, None)
                for sub in ast.walk(fn):
                    val = None
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        val = sub.value
                    elif isinstance(sub, (ast.Yield,)) and sub.value is not None:
                        val = sub.value
                    elif isinstance(sub, (ast.With, ast.AsyncWith)):
                        for it in sub.items:
                            if isinstance(it.optional_vars, ast.Name):
                                r = self.expr(m, it.context_expr, scope)
                                if r:
                                    scope[it.optional_vars.id] = r
                        continue
                    elif isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Name):
                        r = self.expr(m, sub.value, scope)
                        if r and r[0] in ("sdk", "session", "inst", "sessionmaker"):
                            scope[sub.targets[0].id] = r
                        continue
                    if val is not None:
                        r = self.expr(m, val, scope)
                        if r and r[0] in ("sdk", "session", "inst"):
                            res = r
                            break
        finally:
            self._busy.discard(key)
        self._ret[key] = res
        return res

    def param_scope(self, m: PyModule, fn, cls):
        scope = {}
        args = fn.args
        allargs = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        for i, a in enumerate(allargs):
            if i == 0 and cls and a.arg in ("self", "cls"):
                scope[a.arg] = ("self", m, cls) if a.arg == "self" else ("class", m, cls)
                continue
            t = self.annotation_type(m, a.annotation) if a.annotation is not None else None
            if t is None and a.annotation is not None:
                txt = unparse(a.annotation, 120)
                if re.search(r"\b(Async)?Session\b", txt):
                    t = ("session",)
                elif "BackgroundTasks" in txt:
                    t = ("bgtasks",)
            if t is None and SESSION_NAME_RE.fullmatch(a.arg or "") and a.arg in ("db", "session", "sess", "conn", "read_db", "write_db", "db_session"):
                t = ("session",)
            if t is not None:
                scope[a.arg] = t
        return scope

    # -- constants (prefixes, paths) ------------------------------------------------
    def const(self, m, e, depth=0):
        """Best-effort string value of an expression: literals, f-strings, +, module constants,
        and class attributes reached through instances (settings.API_V1_STR)."""
        if e is None or depth > 8:
            return None
        if isinstance(e, ast.Constant) and isinstance(e.value, str):
            return e.value
        if isinstance(e, ast.JoinedStr):
            parts = []
            for v in e.values:
                if isinstance(v, ast.Constant):
                    parts.append(str(v.value))
                elif isinstance(v, ast.FormattedValue):
                    c = self.const(m, v.value, depth + 1)
                    if c is None:
                        return None
                    parts.append(c)
            return "".join(parts)
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            a, b = self.const(m, e.left, depth + 1), self.const(m, e.right, depth + 1)
            return a + b if a is not None and b is not None else None
        if isinstance(e, ast.Name):
            if e.id in m.assigns:
                return self.const(m, m.assigns[e.id], depth + 1)
            if e.id in m.imports:
                r = self.dotted(m.imports[e.id])
                if r and r[0] == "var":
                    return self.const(r[1], r[1].assigns.get(r[2]), depth + 1)
            return None
        if isinstance(e, ast.Attribute):
            base = self.expr(m, e.value)
            if base and base[0] == "mod":
                bm = base[1]
                return self.const(bm, bm.assigns.get(e.attr), depth + 1) if e.attr in bm.assigns else None
            if base and base[0] in ("inst", "class", "self"):
                return self.class_const(base[1], base[2], e.attr, depth + 1)
        return None

    def class_const(self, m, cls, attr, depth=0):
        cdef = m.classes.get(cls)
        if cdef is None or depth > 8:
            return None
        for stmt in cdef.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == attr and stmt.value is not None:
                return self.const(m, stmt.value, depth + 1)
            if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == attr for t in stmt.targets):
                return self.const(m, stmt.value, depth + 1)
        for b in cdef.bases:
            r = self.expr(m, b)
            if r and r[0] == "class":
                v = self.class_const(r[1], r[2], attr, depth + 1)
                if v is not None:
                    return v
        return None

    # -- expressions --------------------------------------------------------------
    def expr(self, m: PyModule, e, scope=None, depth: int = 0):
        if e is None or depth > 10:
            return None
        if isinstance(e, ast.Await):
            return self.expr(m, e.value, scope, depth + 1)
        if isinstance(e, ast.Name):
            if scope and e.id in scope:
                return scope[e.id]
            if e.id in m.funcs:
                return ("func", m, e.id)
            if e.id in m.classes:
                return ("class", m, e.id)
            if e.id in m.imports:
                return self.dotted(m.imports[e.id])
            if e.id in m.assigns or e.id in m.global_assigns:
                return self.var_type(m, e.id) or ("var", m, e.id)
            return None
        if isinstance(e, ast.Attribute):
            base = self.expr(m, e.value, scope, depth + 1)
            if base is None:
                return None
            k = base[0]
            if k == "mod":
                return self.member(base[1], [e.attr])
            if k == "ext":
                return ("ext", base[1] + "." + e.attr)
            if k == "class":
                if self.find_method(base[1], base[2], e.attr):
                    return ("method", base[1], base[2], e.attr)
                return None
            if k in ("inst", "self"):
                if self.find_method(base[1], base[2], e.attr):
                    return ("method", base[1], base[2], e.attr)
                return self.attr_type(base[1], base[2], e.attr)
            if k == "sdk":
                return ("sdkop", base[1], e.attr)
            if k == "sdkop":
                return ("sdkop", base[1], base[2] + "." + e.attr)
            if k == "session":
                return ("dbop", e.attr)
            if k in ("engine",):
                if e.attr in ("connect", "begin"):
                    return ("enginecall",)
                return None
            if k == "sessionmaker" and e.attr in ("begin",):
                return ("enginecall",)
            if k == "bgtasks":
                return ("bgop", e.attr)
            return None
        if isinstance(e, ast.Call):
            f = self.expr(m, e.func, scope, depth + 1)
            if f is None:
                return None
            k = f[0]
            if k == "class":
                return ("inst", f[1], f[2])
            if k == "enginecall":
                return ("session",)
            if k == "sessionmaker":
                return ("session",)
            if k == "ext":
                d = f[1]
                last = d.split(".")[-1]
                if "sqlalchemy" in d:
                    if last in ("sessionmaker", "async_sessionmaker", "scoped_session", "async_scoped_session"):
                        return ("sessionmaker",)
                    if last in ("Session", "AsyncSession"):
                        return ("session",)
                    if last in ("create_engine", "create_async_engine"):
                        return ("engine",)
                    return None
                sdk = sdk_for_dotted(d)
                if sdk is not None:
                    if sdk.get("family") == "aws":
                        if last in ("client", "resource", "create_client"):
                            return ("sdk", aws_desc(first_str_arg(e, "service_name")))
                        if last == "Session":
                            return ("sdk", {"family": "aws-session"})
                        return None
                    if last in FACTORY_NAMES or (last[:1].isupper() and last not in ("Request",)):
                        desc = dict(sdk)
                        if desc.get("family") == "http":
                            bu = kw_value(e, "base_url")
                            if bu is not None:
                                desc["hint"] = unparse(bu, 120)
                        return ("sdk", desc)
                return None
            if k == "sdkop":
                desc, op = f[1], f[2]
                if desc.get("family") == "aws-session" and op.split(".")[-1] in ("client", "resource"):
                    return ("sdk", aws_desc(first_str_arg(e, "service_name")))
                last = op.split(".")[-1]
                if last in ("with_options", "with_raw_response", "options", "copy", "__aenter__", "__enter__"):
                    return ("sdk", desc)
                return None
            if k == "func":
                fn = f[1].funcs.get(f[2])
                if fn is not None:
                    r = self.func_return_type(f[1], fn)
                    if r:
                        return r
                return None
            if k == "method":
                found = self.find_method(f[1], f[2], f[3])
                if found:
                    r = self.func_return_type(found[1], found[0])
                    if r:
                        return r
                return None
            if k in ("sdk",):
                return f
            return None
        return None


_EXCEPT_NOPAREN = re.compile(r"^(\s*except\*?\s+)(?!\()([\w.]+(?:\s*,\s*[\w.]+)+)(\s+as\s+\w+)?(\s*:)", re.M)


def parse_python(src, filename):
    """ast.parse with a fallback for syntax newer than the running interpreter."""
    try:
        return ast.parse(src, filename=filename)
    except SyntaxError:
        fixed = _EXCEPT_NOPAREN.sub(lambda mo: "%s(%s)%s%s" % (mo.group(1), mo.group(2), mo.group(3) or "", mo.group(4)), src)
        if fixed == src:
            raise
        return ast.parse(fixed, filename=filename)


def build_py_index(root: Path, files, warnings):
    index, mods = {}, []
    for p in files:
        if p.suffix != ".py":
            continue
        rel = relp(root, p)
        try:
            if p.stat().st_size > 1_500_000:
                continue
        except OSError:
            continue
        src = read_text(p)
        if not src:
            continue
        try:
            tree = parse_python(src, rel)
        except (SyntaxError, ValueError) as exc:
            if not is_test(rel):
                warnings.append("python: could not parse %s (%s)" % (rel, exc.__class__.__name__))
            continue
        names, is_pkg = module_names_for(root, p)
        if not names:
            continue
        m = PyModule(names[0], p, rel, tree, is_pkg, is_test(rel))
        mods.append(m)
        for n in names:
            index.setdefault(n, m)
    for m in mods:
        try:
            index_module(m)
        except Exception as exc:  # pragma: no cover
            warnings.append("python: index failed for %s (%s)" % (m.rel, exc))
    return index, mods


def iter_in_order(fn):
    """Pre-order walk of a function body in source order (descends into nested defs/lambdas,
    which usually run during the same request; skips nested classes)."""
    stack = list(reversed(fn.body if hasattr(fn, "body") and isinstance(fn.body, list) else [fn.body]))
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, ast.ClassDef):
            continue
        children = list(ast.iter_child_nodes(n))
        stack.extend(reversed(children))


# ════════════════════════════════════════════════════════════════════════════
# Data entities
# ════════════════════════════════════════════════════════════════════════════

def extract_entities(mods, R: Resolver):
    entities, model_map = [], {}
    for m in mods:
        if m.test:
            continue
        for cname, cdef in m.classes.items():
            table, schema, source = None, None, None
            for stmt in cdef.body:
                tgt = None
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    tgt, val = stmt.targets[0].id, stmt.value
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    tgt, val = stmt.target.id, stmt.value
                if tgt == "__tablename__" and isinstance(val, ast.Constant) and isinstance(val.value, str):
                    table, source = val.value, "sqlalchemy"
                elif tgt == "__table_args__" and val is not None:
                    for sub in ast.walk(val):
                        if isinstance(sub, ast.Dict):
                            for k, v in zip(sub.keys, sub.values):
                                if const_str(k) == "schema" and const_str(v):
                                    schema = const_str(v)
            bases = [unparse(b, 60) for b in cdef.bases]
            if table is None:
                if any(b.endswith("models.Model") or b == "Model" and "django" in str(m.imports.get("Model", "")) for b in bases):
                    app_label = m.name.split(".")[-2] if "." in m.name else m.name
                    table, source = "%s_%s" % (app_label, cname.lower()), "django"
                    for stmt in cdef.body:
                        if isinstance(stmt, ast.ClassDef) and stmt.name == "Meta":
                            for s2 in stmt.body:
                                if isinstance(s2, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "db_table" for t in s2.targets):
                                    table = const_str(s2.value) or table
                elif any("SQLModel" in b for b in bases + R.class_bases(m, cname)) and any(
                        k.arg == "table" and isinstance(k.value, ast.Constant) and k.value.value is True for k in cdef.keywords):
                    table, source = cname.lower(), "sqlmodel"
            if table is None:
                continue
            full = (schema + "." + table) if schema else table
            columns, relations = [], []
            for stmt in cdef.body:
                name, val, ann = None, None, None
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    name, val = stmt.targets[0].id, stmt.value
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    name, val, ann = stmt.target.id, stmt.value, stmt.annotation
                if not name or name.startswith("__"):
                    continue
                call = val if isinstance(val, ast.Call) else None
                fname = ""
                if call is not None:
                    fname = (call.func.attr if isinstance(call.func, ast.Attribute)
                             else call.func.id if isinstance(call.func, ast.Name) else "")
                if fname in ("Column", "mapped_column") or (fname.endswith("Field") and source == "django") or (
                        source == "django" and fname in ("ForeignKey", "OneToOneField", "ManyToManyField")):
                    col = {"name": name, "type": "", "pk": False, "fk": None, "nullable": None}
                    for a in call.args:
                        if isinstance(a, ast.Constant) and isinstance(a.value, str) and fname in ("Column", "mapped_column"):
                            col["name"] = a.value
                            continue
                        if isinstance(a, ast.Call):
                            an = a.func.attr if isinstance(a.func, ast.Attribute) else getattr(a.func, "id", "")
                            if an == "ForeignKey":
                                tgt = const_str(a.args[0]) if a.args else None
                                if tgt:
                                    col["fk"] = tgt.rsplit(".", 1)[0] if "." in tgt else tgt
                                elif a.args:
                                    r = R.expr(m, a.args[0].value if isinstance(a.args[0], ast.Attribute) else a.args[0])
                                    if r and r[0] == "class":
                                        col["fk"] = "@" + r[1].name + "." + r[2]
                                continue
                            if not col["type"]:
                                col["type"] = unparse(a, 40)
                        elif isinstance(a, (ast.Name, ast.Attribute)) and not col["type"]:
                            col["type"] = unparse(a, 40)
                    if source == "django":
                        col["type"] = fname
                        if fname in ("ForeignKey", "OneToOneField", "ManyToManyField") and call.args:
                            target = const_str(call.args[0]) or unparse(call.args[0], 60)
                            col["fk"] = "@django." + target.split(".")[-1]
                    for k in call.keywords:
                        if k.arg == "primary_key" and isinstance(k.value, ast.Constant):
                            col["pk"] = bool(k.value.value)
                        elif k.arg in ("nullable", "null") and isinstance(k.value, ast.Constant):
                            col["nullable"] = bool(k.value.value)
                        elif k.arg in ("unique",) and isinstance(k.value, ast.Constant) and k.value.value:
                            col["unique"] = True
                    if not col["type"] and ann is not None:
                        col["type"] = _mapped_inner(ann)
                    columns.append(col)
                    if col["fk"]:
                        relations.append({"to": col["fk"], "kind": "fk", "column": col["name"]})
                elif fname == "relationship":
                    target = const_str(call.args[0]) if call.args else None
                    if target is None and call.args:
                        target = unparse(call.args[0], 60)
                    if target:
                        relations.append({"to": "@class:" + target.split(".")[-1], "kind": "relationship", "attr": name})
                elif call is None and ann is not None and "Mapped" in unparse(ann, 80):
                    inner = _mapped_inner(ann)
                    if not re.search(r"\b(list|List|set|Set)\[", inner) and not inner[:1].isupper() or inner in ("UUID", "Decimal", "Any"):
                        columns.append({"name": name, "type": inner, "pk": False, "fk": None,
                                        "nullable": "None" in inner or "Optional" in inner})
            ent = {"table": full, "label": cname, "module": m.name, "file": m.rel, "line": cdef.lineno,
                   "columns": columns, "relations": relations, "doc": first_para(ast.get_docstring(cdef), 300),
                   "source": source, "base": bases[0] if bases else ""}
            if schema:
                ent["schema"] = schema
            entities.append(ent)
            model_map[(m.name, cname)] = full
    # resolve class-name references in relations to table names
    by_class = {}
    for e in entities:
        by_class.setdefault(e["label"], e["table"])
    by_mod_class = {("@" + e["module"] + "." + e["label"]): e["table"] for e in entities}
    tables = {e["table"] for e in entities}
    bare = {e["table"].split(".")[-1]: e["table"] for e in entities}
    for e in entities:
        for rel in e["relations"]:
            to = rel["to"]
            if to.startswith("@class:"):
                rel["to"] = by_class.get(to[7:], to[7:])
            elif to.startswith("@django."):
                rel["to"] = by_class.get(to[8:], to[8:].lower())
            elif to.startswith("@"):
                rel["to"] = by_mod_class.get(to, to[1:])
            elif to not in tables and to in bare:
                rel["to"] = bare[to]
        for c in e["columns"]:
            fk = c.get("fk")
            if fk and fk.startswith("@"):
                c["fk"] = next((r["to"] for r in e["relations"] if r.get("column") == c["name"]), fk)
    return entities, model_map


def _mapped_inner(ann) -> str:
    txt = unparse(ann, 80)
    mo = re.match(r"^(?:\w+\.)?Mapped\[(.*)\]$", txt)
    return mo.group(1) if mo else txt


# ════════════════════════════════════════════════════════════════════════════
# Python web frameworks: FastAPI / Starlette, Flask, Django
# ════════════════════════════════════════════════════════════════════════════

FASTAPI_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace", "websocket", "api_route"}


def _flat_stmts(body):
    """Statements in a body, descending into if/for/while/with/try blocks (not into defs/classes)."""
    for stmt in body:
        yield stmt
        if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
            yield from _flat_stmts(stmt.body)
            yield from _flat_stmts(getattr(stmt, "orelse", None) or [])
        elif isinstance(stmt, ast.Try) or type(stmt).__name__ == "TryStar":
            yield from _flat_stmts(stmt.body)
            for h in stmt.handlers:
                yield from _flat_stmts(h.body)
            yield from _flat_stmts(stmt.orelse or [])
            yield from _flat_stmts(stmt.finalbody or [])


def _scopes(m: PyModule):
    """(scope_name, statements, fn_node) for the module body and every function."""
    yield (None, m.tree.body, None)
    for node in ast.walk(m.tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield (node.name, node.body, node)


def _call_target_name(R, m, call, scope_types=None):
    r = R.expr(m, call.func, scope_types)
    return r[1] if r and r[0] == "ext" else None


class PyWeb:
    """Discovers apps, routers, includes, routes, middleware and lifecycle hooks."""

    def __init__(self, R: Resolver, mods, warnings):
        self.R = R
        self.mods = [m for m in mods if not m.test]
        self.warnings = warnings
        self.objs = {}           # key -> obj
        self.routes = []
        self.framework = None

    def key_for(self, m, scope, var):
        return (m.name, scope, var)

    def lookup_obj(self, m, scope, expr):
        """Resolve an expression to an app/router object key."""
        if isinstance(expr, ast.Name):
            for k in ((m.name, scope, expr.id), (m.name, None, expr.id)):
                if k in self.objs:
                    return k
            if expr.id in m.imports:
                dotted = m.imports[expr.id]
                if "." in dotted:
                    mod, var = dotted.rsplit(".", 1)
                    target = self.R.index.get(mod)
                    if target is not None and (target.name, None, var) in self.objs:
                        return (target.name, None, var)
                    r = self.R.dotted(dotted)
                    if r and r[0] == "var" and (r[1].name, None, r[2]) in self.objs:
                        return (r[1].name, None, r[2])
            return None
        if isinstance(expr, ast.Attribute):
            base = self.R.expr(m, expr.value)
            if base and base[0] == "mod":
                k = (base[1].name, None, expr.attr)
                if k in self.objs:
                    return k
            return None
        return None

    def discover(self):
        # 1) app + router objects
        for m in self.mods:
            for scope, body, fn in _scopes(m):
                for stmt in _flat_stmts(body):
                    if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                        continue
                    val = stmt.value
                    if not isinstance(val, ast.Call):
                        continue
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    names = [t.id for t in targets if isinstance(t, ast.Name)]
                    if not names:
                        continue
                    d = _call_target_name(self.R, m, val) or ""
                    last = d.split(".")[-1]
                    kind = None
                    if d.startswith(("fastapi", "starlette")) and last in ("FastAPI", "Starlette"):
                        kind, fw = "app", "fastapi" if last == "FastAPI" else "starlette"
                    elif d.startswith("fastapi") and last == "APIRouter":
                        kind, fw = "router", "fastapi"
                    elif d.startswith("flask") and last == "Flask":
                        kind, fw = "app", "flask"
                    elif d.startswith("flask") and last == "Blueprint":
                        kind, fw = "router", "flask"
                    elif d.startswith(("quart",)) and last in ("Quart", "Blueprint"):
                        kind, fw = ("app" if last == "Quart" else "router"), "flask"
                    if not kind:
                        continue
                    for var in names:
                        key = (m.name, scope, var)
                        prefix = self.R.const(m, kw_value(val, "prefix") or kw_value(val, "url_prefix")) or ""
                        tags = [const_str(t) for t in (getattr(kw_value(val, "tags"), "elts", None) or []) if const_str(t)]
                        deps = [(m, d_) for d_ in self.dep_exprs(m, kw_value(val, "dependencies"))]
                        self.objs[key] = {
                            "key": key, "kind": kind, "fw": fw, "module": m, "var": var, "scope": scope,
                            "line": stmt.lineno, "prefix": prefix, "tags": tags, "deps": deps, "includes": [],
                            "routes": [], "middleware": [], "wrappers": [], "lifespan": kw_value(val, "lifespan"),
                            "startup": [], "title": const_str(kw_value(val, "title")), "call": val,
                            "docs_url": const_str(kw_value(val, "docs_url")),
                        }
                        self.framework = self.framework or fw
        # 2) includes, middleware, wrappers, decorated routes
        for m in self.mods:
            for scope, body, fn in _scopes(m):
                for stmt in _flat_stmts(body):
                    self._scan_stmt(m, scope, stmt)
                for stmt in _flat_stmts(body):
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._scan_decorators(m, scope, stmt)
        return self

    def dep_exprs(self, m, list_expr):
        out = []
        if isinstance(list_expr, (ast.List, ast.Tuple)):
            for el in list_expr.elts:
                if isinstance(el, ast.Call):
                    fname = el.func.attr if isinstance(el.func, ast.Attribute) else getattr(el.func, "id", "")
                    if fname in ("Depends", "Security") and el.args:
                        out.append(el.args[0])
        return out

    def _scan_stmt(self, m, scope, stmt):
        call = None
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
        elif isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            self._maybe_wrapper(m, scope, call)
            return
        elif isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
            self._maybe_wrapper(m, scope, stmt.value)
            return
        if call is None or not isinstance(call.func, ast.Attribute):
            return
        owner = self.lookup_obj(m, scope, call.func.value)
        if owner is None:
            return
        o = self.objs[owner]
        attr = call.func.attr
        if attr in ("include_router", "register_blueprint") and call.args:
            child = self.lookup_obj(m, scope, call.args[0])
            if child is None:
                self.warnings.append("routes: could not resolve %s(%s) in %s:%d" % (
                    attr, unparse(call.args[0], 40), m.rel, call.lineno))
                return
            o["includes"].append({
                "child": child,
                "prefix": self.R.const(m, kw_value(call, "prefix") or kw_value(call, "url_prefix")),
                "deps": [(m, d_) for d_ in self.dep_exprs(m, kw_value(call, "dependencies"))],
                "tags": [const_str(t) for t in (getattr(kw_value(call, "tags"), "elts", None) or []) if const_str(t)],
                "override_prefix": attr == "register_blueprint",
            })
        elif attr == "add_middleware" and call.args:
            cls = call.args[0]
            r = self.R.expr(m, cls)
            o["middleware"].append(self._mw_entry(m, r, cls, call))
        elif attr in ("add_api_route", "add_route", "add_url_rule", "add_api_websocket_route", "add_websocket_route") and call.args:
            path = self.R.const(m, call.args[0])
            ep = call.args[1] if len(call.args) > 1 else (kw_value(call, "endpoint") or kw_value(call, "view_func"))
            r = self.R.expr(m, ep) if ep is not None else None
            if path is None or not r or r[0] != "func":
                return
            methods = self._methods_kw(call) or (["WS"] if "websocket" in attr else ["GET"])
            fdef = r[1].funcs.get(r[2])
            for meth in methods:
                o["routes"].append({"method": meth, "path": path, "fn": fdef, "module": r[1], "deps": [],
                                    "kw": call, "line": call.lineno, "decl_module": m})
        elif attr == "add_event_handler" and len(call.args) >= 2 and const_str(call.args[0]) == "startup":
            r = self.R.expr(m, call.args[1])
            if r and r[0] == "func":
                o["startup"].append((r[1], r[1].funcs.get(r[2])))
        elif attr in ("before_request", "before_app_request") and call.args:
            r = self.R.expr(m, call.args[0])
            o["middleware"].append(self._mw_entry(m, r, call.args[0], call, func_mw=True))

    def _maybe_wrapper(self, m, scope, call):
        # SomeMiddleware(app) wrapping an app object -> outermost ASGI layer
        if not call.args or not isinstance(call.args[0], ast.Name):
            return
        owner = self.lookup_obj(m, scope, call.args[0])
        if owner is None or self.objs[owner]["kind"] != "app":
            return
        r = self.R.expr(m, call.func)
        if r and r[0] in ("class", "ext"):
            name = r[2] if r[0] == "class" else r[1].split(".")[-1]
            if name in ("FastAPI", "Starlette", "Flask"):
                return
            self.objs[owner]["wrappers"].append(self._mw_entry(m, r, call.func, call))

    def _mw_entry(self, m, r, expr, call, func_mw=False):
        if r and r[0] == "class":
            cdef = r[1].classes.get(r[2])
            return {"name": r[2], "module": r[1], "line": cdef.lineno if cdef else call.lineno,
                    "doc": first_para(ast.get_docstring(cdef)) if cdef else "", "external": False,
                    "kwargs": {k.arg: unparse(k.value, 80) for k in call.keywords if k.arg}}
        if r and r[0] == "func":
            fdef = r[1].funcs.get(r[2])
            return {"name": r[2], "module": r[1], "line": fdef.lineno if fdef else call.lineno,
                    "doc": first_para(ast.get_docstring(fdef)) if fdef else "", "external": False, "kwargs": {}}
        name = (r[1].split(".")[-1] if r and r[0] == "ext" else unparse(expr, 50)) or "middleware"
        return {"name": name, "module": None, "line": call.lineno, "doc": KNOWN_MIDDLEWARE.get(name, ""),
                "external": True, "dotted": r[1] if r and r[0] == "ext" else "", "decl": m,
                "kwargs": {k.arg: unparse(k.value, 80) for k in call.keywords if k.arg}}

    def _methods_kw(self, call):
        v = kw_value(call, "methods")
        if isinstance(v, (ast.List, ast.Tuple, ast.Set)):
            return [str(const_str(x)).upper() for x in v.elts if const_str(x)]
        return None

    def _scan_decorators(self, m, scope, fn):
        for dec in fn.decorator_list:
            call = dec if isinstance(dec, ast.Call) else None
            target = call.func if call is not None else dec
            if not isinstance(target, ast.Attribute):
                continue
            owner = self.lookup_obj(m, scope, target.value)
            if owner is None:
                continue
            o = self.objs[owner]
            attr = target.attr
            if attr == "on_event" and call is not None and const_str(call.args[0] if call.args else None) == "startup":
                o["startup"].append((m, fn))
                continue
            if attr == "middleware" and call is not None:
                o["middleware"].append({"name": fn.name, "module": m, "line": fn.lineno,
                                        "doc": first_para(ast.get_docstring(fn)), "external": False, "kwargs": {}})
                continue
            if attr in ("before_request", "before_app_request"):
                o["middleware"].append({"name": fn.name, "module": m, "line": fn.lineno,
                                        "doc": first_para(ast.get_docstring(fn)), "external": False, "kwargs": {}})
                continue
            if call is None:
                continue
            path = self.R.const(m, call.args[0]) if call.args else self.R.const(m, kw_value(call, "path") or kw_value(call, "rule"))
            if path is None:
                continue
            if attr in FASTAPI_METHODS and o["fw"] in ("fastapi", "starlette"):
                methods = ["WS"] if attr == "websocket" else (self._methods_kw(call) or ["GET"]) if attr == "api_route" else [attr.upper()]
            elif attr == "route":
                methods = self._methods_kw(call) or ["GET"]
            elif attr in ("get", "post", "put", "patch", "delete") and o["fw"] == "flask":
                methods = [attr.upper()]
            elif attr == "websocket":
                methods = ["WS"]
            else:
                continue
            deps = [(m, d_) for d_ in self.dep_exprs(m, kw_value(call, "dependencies"))]
            for meth in methods:
                o["routes"].append({"method": meth, "path": path, "fn": fn, "module": m, "deps": deps, "kw": call,
                                    "line": fn.lineno, "decorators": [d for d in fn.decorator_list if d is not dec],
                                    "decl_module": m})

    # -- mounting -------------------------------------------------------------------
    def mounted_routes(self):
        out, seen_routers = [], set()

        def mount(key, prefix, deps, tags, depth, override=None):
            if depth > 12:
                return
            o = self.objs[key]
            own_prefix = o["prefix"] if override is None else override
            full_prefix = prefix + (own_prefix or "")
            all_deps = deps + o["deps"]
            all_tags = tags + o["tags"]
            seen_routers.add(key)
            for r in o["routes"]:
                path = _join_path(full_prefix, r["path"])
                out.append(dict(r, path=path, deps=all_deps + r["deps"], tags=all_tags + _route_tags(r), router=key,
                                mounted=True))
            for inc in o["includes"]:
                if inc["override_prefix"]:
                    mount(inc["child"], full_prefix, all_deps + inc["deps"], all_tags + inc["tags"], depth + 1,
                          override=inc["prefix"] if inc["prefix"] is not None else None)
                else:
                    mount(inc["child"], full_prefix + (inc["prefix"] or ""), all_deps + inc["deps"],
                          all_tags + inc["tags"], depth + 1)

        apps = [k for k, o in self.objs.items() if o["kind"] == "app"]
        for k in apps:
            mount(k, "", [], [], 0)
        for k, o in self.objs.items():
            if k not in seen_routers and o["kind"] == "router":
                included_somewhere = any(inc["child"] == k for oo in self.objs.values() for inc in oo["includes"])
                if not included_somewhere:
                    before = len(out)
                    mount(k, "", [], [], 0)
                    for r in out[before:]:
                        r["mounted"] = bool(not apps)
        return out


def _route_tags(r):
    v = kw_value(r["kw"], "tags") if r.get("kw") is not None else None
    return [const_str(t) for t in (getattr(v, "elts", None) or []) if const_str(t)]


def _join_path(a, b):
    a = a or ""
    b = b or ""
    if not a:
        p = b
    elif not b:
        p = a
    else:
        p = a.rstrip("/") + "/" + b.lstrip("/") if b != "/" else a.rstrip("/") + "/"
    p = p or "/"
    if not p.startswith("/"):
        p = "/" + p
    p = re.sub(r"/{2,}", "/", p)
    p = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", p)  # flask <int:id>
    p = re.sub(r"\{(\w+):[^}]+\}", r"{\1}", p)   # {path:path}
    return p


# ════════════════════════════════════════════════════════════════════════════
# The flow builder (call-graph walker)
# ════════════════════════════════════════════════════════════════════════════

SKIP_PARTS = {"models", "model", "schemas", "schema", "dto", "dtos", "types", "typing", "enums", "constants",
              "exceptions", "errors", "migrations", "alembic", "config", "settings", "conf", "logging", "logger",
              "versions", "i18n", "locale", "locales", "templates", "static"}
SKIP_FILES = {"config", "settings", "conf", "constants", "enums", "exceptions", "errors", "logging_config", "logger",
              "types", "schemas", "models", "version", "__version__", "consts"}
UTIL_PARTS = {"utils", "util", "helpers", "helper", "common", "shared", "lib", "libs", "tools", "toolkit"}


class Graph:
    def __init__(self):
        self.nodes = {}

    def ensure(self, nid, **attrs):
        n = self.nodes.get(nid)
        if n is None:
            n = {"id": nid}
            n.update({k: v for k, v in attrs.items() if v not in (None, "", [], {})})
            self.nodes[nid] = n
        return nid


class FlowBuilder:
    def __init__(self, R: Resolver, web: PyWeb, model_map, graph: Graph, db_label, max_depth=4, max_steps=60):
        self.R = R
        self.web = web
        self.model_map = model_map
        self.g = graph
        self.max_depth = max_depth
        self.max_steps = max_steps
        self.db_label = db_label or "Database"
        self.router_mods = set()
        self.app_mods = set()
        self.dep_modules = set()
        self._cache = {}
        self._roles = {}
        self.async_calls = set()
        self.skip_calls = set()

    # -- module roles + nodes ----------------------------------------------------------
    def role(self, m: PyModule):
        if m.name in self._roles:
            return self._roles[m.name]
        r = self._role(m)
        self._roles[m.name] = r
        return r

    def _role(self, m: PyModule):
        if m.name in self.app_mods:
            return "app"
        if m.name in self.router_mods:
            return "router"
        if m.test:
            return None
        parts = [p.lower() for p in m.rel[:-3].split("/")]
        dirs, stem = set(parts[:-1]), parts[-1]
        if stem == "__init__":
            stem = parts[-2] if len(parts) > 1 else stem
        if dirs & SKIP_PARTS or stem in SKIP_FILES or stem.endswith(("_schema", "_schemas", "_model", "_models",
                                                                       "_types", "_enums", "_constants", "_config", "_settings")):
            return None
        if dirs & {"db", "database", "databases"} or stem in ("db", "database", "session", "engine", "base", "deps_db"):
            return "db"
        if dirs & {"dependencies", "deps", "guards", "permissions"} or stem in ("deps", "dependencies", "guards", "permissions"):
            return "guard"
        if dirs & {"middleware", "middlewares"}:
            return "middleware"
        if dirs & {"tasks", "jobs", "workers", "worker", "celery", "cron", "scheduler", "consumers"} or stem.endswith(
                ("_task", "_tasks", "_job", "_jobs", "_worker", "_consumer")) or stem in ("tasks", "jobs", "worker"):
            return "worker"
        if dirs & {"repositories", "repository", "repos", "repo", "crud", "dal", "dao", "stores", "store"} or stem.endswith(
                ("_repo", "_repository", "_crud", "_dao", "_store")):
            return "repository"
        if dirs & {"clients", "client", "adapters", "integrations", "gateways", "providers", "external"} or stem.endswith(
                ("_client", "_adapter", "_gateway", "_api", "_sdk", "_provider", "_mailer")):
            return "adapter"
        if dirs & {"services", "service", "domain", "usecases", "use_cases", "logic", "business", "managers", "handlers",
                   "core", "engine", "security", "auth", "knowledge", "features", "modules"} or stem.endswith("_service"):
            return "service"
        if dirs & UTIL_PARTS or stem in ("utils", "helpers", "util", "helper", "common"):
            return "util"
        return "module"

    ROLE_KIND = {"router": ("router", "api"), "guard": ("guard", "api"), "middleware": ("middleware", "app"),
                 "worker": ("worker", "jobs"), "repository": ("repository", "domain"), "adapter": ("service", "domain"),
                 "service": ("service", "domain"), "module": ("module", "domain"), "util": ("module", "domain")}

    def node_for(self, m: PyModule):
        role = self.role(m)
        if role is None or role == "db":
            return None
        if role == "app":
            return "app"
        kind, tier = self.ROLE_KIND[role]
        nid = "py:" + m.name
        if nid not in self.g.nodes:
            parts = m.rel.split("/")
            label = parts[-1][:-3] if parts[-1] != "__init__.py" else (parts[-2] if len(parts) > 1 else m.name)
            self.g.ensure(nid, label=label, kind=kind, tier=tier, sub="/".join(parts[:-1]) or ".",
                          summary=m.doc, refs=[{"path": m.rel, "line": 1}], source="scan",
                          tags=["adapter"] if role == "adapter" else None)
        return nid

    def db_node(self):
        return self.g.ensure("db:main", label=self.db_label, kind="database", tier="data", source="scan",
                             summary="Primary database (detected from the ORM/driver in use).")

    def ext_node(self, desc):
        nid = desc["id"]
        self.g.ensure(nid, label=desc["label"], kind=desc["kind"], tier=desc.get("tier", "external"), source="scan")
        return nid

    # -- HTTP target inference ------------------------------------------------------------
    URL_ATTR = re.compile(r"^([a-z][a-z0-9_]*?)_(?:api_|service_)?(?:base_)?(?:url|uri|endpoint|host|base|origin)$")

    def _url_names(self, node, m=None, depth=0):
        out = []
        for n in ast.walk(node):
            if (m is not None and depth < 2 and isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                    and n.func.id in m.funcs and m.funcs[n.func.id] is not node):
                out.extend(self._url_names(m.funcs[n.func.id], m, depth + 1))
                continue
            if isinstance(n, ast.Attribute):
                mo = self.URL_ATTR.match(n.attr)
                if mo:
                    out.append(mo.group(1))
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.startswith(("http://", "https://")):
                host = urlparse(n.value).hostname
                if host and host not in ("localhost", "127.0.0.1", "0.0.0.0") and "." in host:
                    out.append(host)
        return out

    def http_desc(self, m: PyModule, fn, call=None, hint=None):
        cands = []
        if call is not None:
            srcs = []
            if call.args:
                srcs.append(call.args[0])
            for kwname in ("url", "base_url", "endpoint"):
                v = kw_value(call, kwname)
                if v is not None:
                    srcs.append(v)
            for src in srcs:
                if isinstance(src, ast.Name) and fn is not None:  # url built earlier in the function
                    for sub in ast.walk(fn):
                        if (isinstance(sub, ast.Assign) and any(isinstance(t, ast.Name) and t.id == src.id for t in sub.targets)
                                and getattr(sub, "lineno", 0) <= call.lineno):
                            cands.extend(self._url_names(sub.value, m))
                else:
                    cands.extend(self._url_names(src, m))
        if not cands and hint:
            mo = re.search(r"\.([a-z][a-z0-9_]*?)_(?:api_|service_)?(?:base_)?(?:url|uri|endpoint|host)\b", hint)
            if mo:
                cands.append(mo.group(1))
        if not cands and fn is not None:
            # prefer a base_url= given to a client factory in this function, then the most common URL setting
            for sub in ast.walk(fn):
                if isinstance(sub, ast.Call):
                    v = kw_value(sub, "base_url")
                    if v is not None:
                        cands.extend(self._url_names(v, m))
            if not cands:
                c2 = self._url_names(fn, m)
                if c2:
                    cands = [Counter(c2).most_common(1)[0][0]]
        if not cands:
            c2 = self._url_names(m.tree)
            if c2:
                cands = [Counter(c2).most_common(1)[0][0]]
        if not cands:
            stem = m.rel.split("/")[-1][:-3]
            stem = re.sub(r"_(client|api|service|adapter|gateway|http|sdk)$", "", stem)
            cands = [stem or "external"]
        name = cands[0]
        if "." in name:  # hostname
            base = name.split(".")
            label = ".".join(base[-2:]) if len(base) >= 2 else name
            slug = slugify(label)
            label = label + " API"
        else:
            slug = slugify(name)
            label = humanize(name) + " API"
        kind = "external"
        low = name.lower()
        for keys, k in HTTP_KIND_HINTS:
            if any(key in low for key in keys):
                kind = k
                break
        return {"id": "ext:" + slug, "label": label, "kind": kind, "tier": "external"}

    # -- walking --------------------------------------------------------------------------
    def walk(self, m: PyModule, fn, cls, node_id, depth=0, visited=frozenset(), lane=None, inline=0):
        """Returns dict(steps, errors, reads, writes, ext). Cached.
        depth counts hops between nodes; inline counts same-node helper calls (cheap)."""
        key = (m.name, cls, id(fn), node_id, depth, lane, inline)
        if key in self._cache:
            return self._cache[key]
        ident = (m.name, cls, getattr(fn, "name", "?"))
        empty = {"steps": [], "errors": [], "reads": [], "writes": [], "ext": []}
        if fn is None or depth > self.max_depth or inline > 5 or ident in visited:
            return empty
        visited = visited | {ident}
        res = self._walk(m, fn, cls, node_id, depth, visited, lane, inline)
        self._cache[key] = res
        return res

    def _walk(self, m, fn, cls, node_id, depth, visited, lane, inline=0):
        R = self.R
        scope = R.param_scope(m, fn, cls)
        steps, errors, reads, writes, exts = [], [], [], [], []
        clusters, cur = [], [None]
        model_refs = []  # (table, line)

        def cluster(line):
            if cur[0] is None:
                c = {"pos": len(steps), "line": line, "write": False, "read": False, "exec": False,
                     "stmt_r": [], "stmt_w": [], "new": [], "sql_write": False, "sql_read": False}
                clusters.append(c)
                cur[0] = c
            return cur[0]
        async_ids = set()
        last_block = {"start": None, "end": None, "sig": None}

        def add_tables(lst, t):
            if t and t not in lst:
                lst.append(t)

        for n in iter_in_order(fn):
            if isinstance(n, ast.Assign):
                t = R.expr(m, n.value, scope)
                for tg in n.targets:
                    if isinstance(tg, ast.Name):
                        if t and t[0] in ("inst", "sdk", "session", "sessionmaker", "engine", "mod", "bgtasks", "self"):
                            scope[tg.id] = t
                        elif tg.id in scope and tg.id not in ("self",):
                            scope.pop(tg.id, None)
                continue
            if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
                t = R.expr(m, n.value, scope) if n.value is not None else None
                t = t or R.annotation_type(m, n.annotation)
                if t:
                    scope[n.target.id] = t
                continue
            if isinstance(n, (ast.With, ast.AsyncWith)):
                for it in n.items:
                    if isinstance(it.optional_vars, ast.Name):
                        t = R.expr(m, it.context_expr, scope)
                        if t and t[0] in ("sdk", "session", "inst"):
                            scope[it.optional_vars.id] = t
                continue
            if isinstance(n, ast.Raise) and n.exc is not None:
                for err in self.http_errors(m, n.exc, scope):
                    errors.append(dict(err, failsAt=node_id, ref={"path": m.rel, "line": n.lineno}))
                continue
            if isinstance(n, ast.Return) and isinstance(n.value, ast.Call):
                err = self.error_response(m, n.value)
                if err:
                    errors.append(dict(err, failsAt=node_id, ref={"path": m.rel, "line": n.lineno}))
                continue
            if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(getattr(n, "ctx", None), ast.Load):
                tb = self.model_table(m, n, scope)
                if tb:
                    model_refs.append((tb, getattr(n, "lineno", 0)))
                continue
            if not isinstance(n, ast.Call):
                continue
            if id(n) in self.skip_calls:
                continue
            fname = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            if fname == "abort":
                for err in self.http_errors(m, n, scope):
                    errors.append(dict(err, failsAt=node_id, ref={"path": m.rel, "line": n.lineno}))
                continue
            ev = self.classify(m, n, scope, async_ids)
            if not ev:
                continue
            kind = ev[0]
            if kind == "db":
                db = cluster(n.lineno)
                op = ev[1]
                if op in DB_WRITE_OPS and op not in ("update",) or op in ("add", "add_all", "commit", "flush", "merge", "delete"):
                    db["write"] = True
                elif op in ("execute", "exec", "exec_driver_sql", "run_sync", "stream"):
                    db["exec"] = True
                else:
                    db["read"] = True
                    for a in n.args[:2]:  # session.get(Model, id) / session.scalar(Model ...)
                        tb = self.model_table(m, a, scope)
                        if tb:
                            add_tables(db["stmt_r"], tb)
            elif kind == "django":
                db = cluster(n.lineno)
                table, op = ev[1], ev[2]
                if op in DJANGO_WRITE or op in ("save",):
                    db["write"] = True
                    add_tables(db["stmt_w"], table)
                else:
                    db["read"] = True
                    add_tables(db["stmt_r"], table)
            elif kind == "stmt":
                db = cluster(n.lineno)
                what, call = ev[1], ev[2]
                targets = []
                for a in call.args[:3]:
                    tb = self.model_table(m, a.value if isinstance(a, ast.Attribute) and isinstance(a.value, (ast.Name, ast.Attribute)) else a, scope)
                    if tb:
                        targets.append(tb)
                if what == "select":
                    for tb in targets:
                        add_tables(db["stmt_r"], tb)
                    db["sql_read"] = True
                elif what in ("insert", "update", "delete", "upsert", "values"):
                    for tb in targets:
                        add_tables(db["stmt_w"], tb)
                    db["sql_write"] = True
                elif what == "text":
                    sql = str_from(call.args[0]) if call.args else None
                    if sql:
                        verb = SQL_VERB_RE.match(sql)
                        tbls = [t for t in SQL_TABLE_RE.findall(sql) if t.lower() not in ("select", "lateral", "unnest")]
                        if verb and verb.group(1).lower() in ("insert", "update", "delete", "upsert", "merge", "copy"):
                            db["sql_write"] = True
                            for t in tbls:
                                add_tables(db["stmt_w"], t)
                        else:
                            db["sql_read"] = True
                            for t in tbls:
                                add_tables(db["stmt_r"], t)
            elif kind == "new":
                add_tables(cluster(n.lineno)["new"], ev[1])
            elif kind == "ext":
                desc, op, call = ev[1], ev[2], ev[3]
                if desc.get("family") == "http":
                    desc = self.http_desc(m, fn, call, desc.get("hint"))
                elif desc.get("family") in ("aws", "aws-session"):
                    desc = aws_desc(None)
                if "id" not in desc:
                    continue
                tgt = self.ext_node(desc)
                if tgt == node_id:
                    continue
                label = op.split(".")[-1]
                if desc.get("kind") in ("llm",) and label in ("create", "generate_content", "generate", "stream"):
                    label = op
                steps.append({"from": node_id, "to": tgt, "kind": "query", "label": short(label + "()", 48),
                              "ref": {"path": m.rel, "line": n.lineno}, **({"lane": lane} if lane else {})})
                cur[0] = None  # later DB calls form a new step after this one
                if tgt not in exts:
                    exts.append(tgt)
            elif kind in ("call", "async"):
                sub = self.call_steps(m, ev[1], node_id, depth, visited, n, is_async=(kind == "async"), lane=lane, inline=inline)
                if sub is None:
                    continue
                block = sub["steps"]
                sig = tuple((x.get("from"), x.get("to"), x.get("kind"), x.get("label")) for x in block)
                if block and last_block["sig"] == sig and last_block["end"] == len(steps) and len(block) > 1:
                    first = steps[last_block["start"]]
                    first["repeat"] = first.get("repeat", 1) + 1  # same call block again (e.g. in a loop)
                else:
                    last_block.update(start=len(steps), sig=sig)
                    steps.extend(block)
                    last_block["end"] = len(steps)
                if block:
                    cur[0] = None
                errors.extend(sub["errors"])
                for t in sub["reads"]:
                    add_tables(reads, t)
                for t in sub["writes"]:
                    add_tables(writes, t)
                for e in sub["ext"]:
                    if e not in exts:
                        exts.append(e)
            elif kind == "enqueue":
                pass
            if len(steps) > self.max_steps:
                steps.append({"from": node_id, "to": node_id, "kind": "internal",
                              "label": "… more calls (trace truncated)", "truncated": True})
                break

        # one DB step per cluster of DB calls, placed where the cluster starts
        if clusters:
            ordered = sorted(clusters, key=lambda c: c["line"])
            owned = {id(c): [] for c in clusters}
            for tb, line in model_refs:
                owner = ordered[0]
                for c in ordered:
                    if c["line"] <= line:
                        owner = c
                if tb not in owned[id(owner)]:
                    owned[id(owner)].append(tb)
            for db in sorted(clusters, key=lambda c: c["pos"], reverse=True):
                r_tables = list(db["stmt_r"])
                w_tables = list(db["stmt_w"]) + [t for t in db["new"] if t not in db["stmt_w"]]
                others = [t for t in owned[id(db)] if t not in r_tables and t not in w_tables]
                is_write = db["write"] or db["sql_write"] or bool(db["new"])
                is_read = db["read"] or db["sql_read"] or db["exec"] and not db["sql_write"]
                if is_write and not is_read:
                    w_tables += others
                elif is_read and not is_write:
                    r_tables += others
                elif others:
                    if is_write and not w_tables:
                        w_tables += others
                    else:
                        r_tables += others
                if not is_read and not is_write:
                    is_read = True
                label = _db_label(r_tables, w_tables, is_read, is_write)
                step = {"from": node_id, "to": self.db_node(), "kind": "query", "label": label,
                        "tables": {"read": r_tables, "write": w_tables}, "ref": {"path": m.rel, "line": db["line"]}}
                if lane:
                    step["lane"] = lane
                steps.insert(db["pos"], step)
                for t in r_tables:
                    add_tables(reads, t)
                for t in w_tables:
                    add_tables(writes, t)
        return {"steps": _collapse(steps), "errors": errors, "reads": reads, "writes": writes, "ext": exts}

    def call_steps(self, m, tgt, node_id, depth, visited, call, is_async=False, lane=None, inline=0):
        k = tgt[0]
        if k == "func":
            tm, cls, fname = tgt[1], None, tgt[2]
            fdef = tm.funcs.get(fname)
        elif k == "method":
            found = self.R.find_method(tgt[1], tgt[2], tgt[3])
            if not found:
                return None
            fdef, tm, cls = found
            fname = tgt[3]
        else:
            return None
        if fdef is None:
            return None
        role = self.role(tm)
        if role in (None, "db"):
            return None
        label = ("%s.%s()" % (cls, fname)) if cls else ("%s()" % fname)
        ref = {"path": tm.rel, "line": fdef.lineno, "symbol": label}
        sub_lane = "async" if is_async else lane
        tnode = None if role == "util" else self.node_for(tm)
        same = tnode is None or tnode == node_id
        if same:
            sub = self.walk(tm, fdef, cls, node_id, depth, visited, sub_lane, inline + 1)
            if not sub["steps"] and not sub["errors"]:
                return None
            steps = list(sub["steps"])
            if steps and (tm is not m or is_async):
                steps.insert(0, {"from": node_id, "to": node_id, "kind": "async" if is_async else "internal",
                                 "label": short(label, 48), "detail": first_para(ast.get_docstring(fdef)), "ref": ref,
                                 **({"lane": sub_lane} if sub_lane else {})})
            return dict(sub, steps=steps)
        sub = self.walk(tm, fdef, cls, tnode, depth + 1, visited, sub_lane, 0)
        doc = first_para(ast.get_docstring(fdef))
        extra = {"lane": sub_lane} if sub_lane else {}
        if is_async:
            steps = [{"from": node_id, "to": tnode, "kind": "async", "label": short(label + " (background)", 52),
                      "detail": doc, "ref": ref, **extra}] + sub["steps"]
        elif sub["steps"]:
            ret = unparse(fdef.returns, 40) if fdef.returns is not None else ""
            steps = ([{"from": node_id, "to": tnode, "kind": "call", "label": short(label, 48), "detail": doc, "ref": ref, **extra}]
                     + sub["steps"]
                     + [{"from": tnode, "to": node_id, "kind": "return",
                         "label": short("returns " + ret if ret and ret != "None" else "returns", 48), **extra}])
        else:
            step = {"from": node_id, "to": tnode, "kind": "query", "label": short(label, 48), "detail": doc, "ref": ref, **extra}
            if depth >= 1 and not sub["errors"]:
                step["minor"] = True  # pure helper call (no I/O) below the handler level
            steps = [step]
        return dict(sub, steps=steps)

    def classify(self, m, call, scope, async_ids):
        R = self.R
        f = call.func
        tgt = R.expr(m, f, scope)
        if id(call) in self.async_calls and tgt and tgt[0] in ("func", "method"):
            return ("async", tgt)
        if tgt is None:
            if isinstance(f, ast.Attribute):
                recv = f.value
                rname = recv.id if isinstance(recv, ast.Name) else (recv.attr if isinstance(recv, ast.Attribute) else "")
                if f.attr == "add_task" and call.args:
                    inner = R.expr(m, call.args[0], scope)
                    if inner and inner[0] in ("func", "method"):
                        return ("async", inner)
                    return None
                if f.attr in ("delay", "apply_async", "send", "kiq", "enqueue", "send_with_options"):
                    inner = R.expr(m, recv, scope)
                    if inner and inner[0] in ("func", "method"):
                        return ("async", inner)
                if rname and SESSION_NAME_RE.search(rname) and (f.attr in DB_WRITE_OPS or f.attr in DB_READ_OPS):
                    return ("db", f.attr)
                # Django: Model.objects.<op>(...)
                chain, inner = [], []
                node = f
                while True:
                    if isinstance(node, ast.Attribute):
                        chain.append(node.attr)
                        node = node.value
                    elif isinstance(node, ast.Call):
                        inner.append(node)
                        node = node.func
                    else:
                        break
                if ("objects" in chain or "query" in chain) and len(chain) >= 2:
                    base = R.expr(m, node, scope)
                    if base and base[0] == "class" and (base[1].name, base[2]) in self.model_map:
                        for c in inner:
                            self.skip_calls.add(id(c))  # one statement, not one per chained call
                        return ("django", self.model_map[(base[1].name, base[2])], chain[0])
            return None
        k = tgt[0]
        if k == "dbop":
            return ("db", tgt[1])
        if k == "bgop":
            if tgt[1] == "add_task" and call.args:
                inner = R.expr(m, call.args[0], scope)
                if inner and inner[0] in ("func", "method"):
                    return ("async", inner)
            return None
        if k == "sdkop":
            last = tgt[2].split(".")[-1]
            if last in ("close", "aclose", "__aenter__", "__aexit__", "raise_for_status", "json", "text", "read",
                        "with_options", "copy", "decode", "get_paginator", "model_dump"):
                return None
            return ("ext", tgt[1], tgt[2], call)
        if k == "ext":
            d = tgt[1]
            last = d.split(".")[-1]
            if last in ("create_task", "ensure_future") and call.args and isinstance(call.args[0], ast.Call):
                self.async_calls.add(id(call.args[0]))
                return None
            if d in ("starlette.concurrency.run_in_threadpool", "fastapi.concurrency.run_in_threadpool",
                     "asyncio.to_thread", "anyio.to_thread.run_sync") and call.args:
                inner = R.expr(m, call.args[0], scope)
                if inner and inner[0] in ("func", "method"):
                    return ("call", inner)
                return None
            if "sqlalchemy" in d and last in SQLA_STMT:
                return ("stmt", last, call)
            sdk = sdk_for_dotted(d)
            if sdk is not None and last not in FACTORY_NAMES and not last[:1].isupper():
                if sdk.get("family") == "aws":
                    return None
                return ("ext", sdk, last, call)
            return None
        if k in ("func", "method"):
            return ("call", tgt)
        if k == "class":
            if (tgt[1].name, tgt[2]) in self.model_map:
                return ("new", self.model_map[(tgt[1].name, tgt[2])])
            return None
        return None

    def model_table(self, m, n, scope):
        if isinstance(n, ast.Name):
            if scope and n.id in scope:
                return None
            if n.id in m.classes:
                return self.model_map.get((m.name, n.id))
            if n.id in m.imports:
                r = self.R.dotted(m.imports[n.id])
                if r and r[0] == "class":
                    return self.model_map.get((r[1].name, r[2]))
            return None
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
            base = self.R.expr(m, n.value, scope)
            if base and base[0] == "mod":
                r = self.R.member(base[1], [n.attr])
                if r and r[0] == "class":
                    return self.model_map.get((r[1].name, r[2]))
        return None

    def http_errors(self, m, exc, scope):
        """All HTTP errors a raise can produce (a conditional status_code yields one per branch)."""
        call = exc if isinstance(exc, ast.Call) else None
        sc = (kw_value(call, "status_code") or kw_value(call, "code")) if call is not None else None
        if isinstance(sc, ast.IfExp):
            out, stack = [], [sc]
            while stack:
                node = stack.pop()
                if isinstance(node, ast.IfExp):
                    stack.extend([node.orelse, node.body])
                    continue
                e = self.http_error(m, exc, scope, status_override=node)
                if e and all(e["status"] != o["status"] for o in out):
                    out.append(e)
            return out
        e = self.http_error(m, exc, scope)
        return [e] if e else []

    def http_error(self, m, exc, scope, status_override=None):
        call = exc if isinstance(exc, ast.Call) else None
        if call is None:
            return None
        r = self.R.expr(m, call.func, scope)
        name = ""
        status = None
        detail = None
        if r and r[0] == "ext":
            name = r[1].split(".")[-1]
        elif r and r[0] == "class":
            name = r[2]
            cdef = r[1].classes.get(r[2])
            bases = self.R.class_bases(r[1], r[2])
            if not any(b.split(".")[-1] in ("HTTPException", "WebSocketException", "APIException", "HTTPError") for b in bases):
                return None
            status = self._class_status(r[1], cdef)
        else:
            name = unparse(call.func, 40).split(".")[-1]
        if name in ("HTTPException", "WebSocketException") or (r and r[0] == "class"):
            status = status_from(status_override if status_override is not None else (kw_value(call, "status_code") or kw_value(call, "code") or (call.args[0] if call.args else None))) or status
            detail = str_from(kw_value(call, "detail") or kw_value(call, "reason") or (call.args[1] if len(call.args) > 1 else None))
        elif name == "abort":
            status = status_from(call.args[0] if call.args else None)
            detail = str_from(call.args[1] if len(call.args) > 1 else kw_value(call, "description"))
        elif name in ("ValidationError", "PermissionDenied", "NotAuthenticated", "AuthenticationFailed", "NotFound", "Http404"):
            status = {"ValidationError": 400, "PermissionDenied": 403, "NotAuthenticated": 401,
                      "AuthenticationFailed": 401, "NotFound": 404, "Http404": 404}[name]
            detail = str_from(call.args[0] if call.args else None)
        if not status or status < 300:
            return None
        return {"status": status, "description": short(detail or HTTP_REASONS.get(status, "Error"), 120)}

    def _class_status(self, m, cdef):
        if cdef is None:
            return None
        for stmt in cdef.body:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                if any(isinstance(t, ast.Name) and t.id == "status_code" for t in targets):
                    return status_from(stmt.value)
        for sub in ast.walk(cdef):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "__init__":
                s = status_from(kw_value(sub, "status_code") or (sub.args[0] if sub.args else None))
                if s:
                    return s
        return None

    def error_response(self, m, call):
        r = self.R.expr(m, call.func)
        if not r or r[0] != "ext":
            return None
        last = r[1].split(".")[-1]
        if last not in ("JSONResponse", "Response", "PlainTextResponse", "ORJSONResponse", "HTMLResponse"):
            return None
        status = status_from(kw_value(call, "status_code") or (call.args[1] if len(call.args) > 1 else None))
        if not status or status < 400:
            return None
        detail = str_from(kw_value(call, "content") or (call.args[0] if call.args else None))
        return {"status": status, "description": short(detail or HTTP_REASONS.get(status, "Error"), 120)}


def _db_label(reads, writes, is_read, is_write):
    def lst(ts):
        names = [t.split(".")[-1] for t in ts]
        if not names:
            return ""
        s = ", ".join(names[:3])
        return s + (" +%d" % (len(names) - 3) if len(names) > 3 else "")
    if is_write and writes and (not is_read or not reads):
        return short("write " + lst(writes), 56)
    if is_read and reads and not (is_write and writes):
        return short("read " + lst(reads), 56)
    if reads and writes:
        return short("read %s · write %s" % (lst(reads), lst(writes)), 56)
    if is_write:
        return "write (SQL)"
    return "query (SQL)"


def _collapse(steps):
    out = []
    for s in steps:
        if out:
            p = out[-1]
            if (p["from"], p["to"], p["kind"], p["label"]) == (s["from"], s["to"], s["kind"], s["label"]) and s["kind"] in ("query", "internal"):
                p["repeat"] = p.get("repeat", 1) + 1
                continue
        out.append(s)
    return out


# ════════════════════════════════════════════════════════════════════════════
# Python model assembly
# ════════════════════════════════════════════════════════════════════════════

def is_session_dep(R: Resolver, m, fdef, name):
    if re.search(r"(^|_)(db|session|database|conn|connection|uow|engine)(_|$)", name or "", re.I):
        return True
    if fdef is not None:
        r = R.func_return_type(m, fdef)
        if r and r[0] == "session":
            return True
    return False


SCHEME_DETAIL = {
    "HTTPBearer": "FastAPI's HTTPBearer reads the 'Authorization: Bearer <token>' header and rejects the request if it is missing.",
    "OAuth2PasswordBearer": "Reads the bearer token from the Authorization header (OAuth2 password flow).",
    "OAuth2AuthorizationCodeBearer": "Reads the bearer token from the Authorization header (OAuth2 code flow).",
    "APIKeyHeader": "Reads an API key from a request header.",
    "APIKeyCookie": "Reads an API key from a cookie.",
    "APIKeyQuery": "Reads an API key from the query string.",
    "HTTPBasic": "Reads HTTP Basic credentials from the Authorization header.",
    "OpenIdConnect": "Reads an OpenID Connect token from the Authorization header.",
}


def security_scheme(R: Resolver, m, expr):
    """Name of a fastapi.security scheme behind a Depends() argument, if any."""
    target = expr
    if isinstance(expr, ast.Name) and expr.id in m.assigns:
        target = m.assigns[expr.id]
    elif isinstance(expr, ast.Name) and expr.id in m.imports:
        r = R.dotted(m.imports[expr.id])
        if r and r[0] == "var":
            target = r[1].assigns.get(r[2])
            m = r[1]
    if isinstance(target, ast.Call):
        r = R.expr(m, target.func)
        if r and r[0] == "ext" and r[1].startswith("fastapi.security"):
            return r[1].split(".")[-1]
    return None


def py_dep_target(R: Resolver, m, expr):
    """Returns (label, module, fdef, cls) for a Depends() argument."""
    if isinstance(expr, ast.Call):
        tgt = R.expr(m, expr.func)
        args = ", ".join(unparse(a, 20) for a in expr.args[:2])
        if tgt and tgt[0] == "func":
            fdef = tgt[1].funcs.get(tgt[2])
            inner = _returned_closure(fdef)
            return ("%s(%s)" % (tgt[2], args), tgt[1], inner or fdef, None, tgt[2])
        if tgt and tgt[0] == "class":
            cdef = tgt[1].classes.get(tgt[2])
            found = R.find_method(tgt[1], tgt[2], "__call__")
            return ("%s(%s)" % (tgt[2], args), tgt[1], found[0] if found else None, tgt[2], tgt[2])
        return (unparse(expr, 40), None, None, None, unparse(expr.func, 40))
    tgt = R.expr(m, expr)
    if tgt and tgt[0] == "func":
        return (tgt[2], tgt[1], tgt[1].funcs.get(tgt[2]), None, tgt[2])
    if tgt and tgt[0] == "class":
        found = R.find_method(tgt[1], tgt[2], "__call__") or R.find_method(tgt[1], tgt[2], "__init__")
        return (tgt[2], tgt[1], found[0] if found else None, tgt[2], tgt[2])
    if tgt and tgt[0] == "method":
        found = R.find_method(tgt[1], tgt[2], tgt[3])
        return ("%s.%s" % (tgt[2], tgt[3]), tgt[1], found[0] if found else None, tgt[2], tgt[3])
    return (unparse(expr, 40), None, None, None, unparse(expr, 40))


def _returned_closure(fdef):
    if fdef is None:
        return None
    inner = {s.name: s for s in fdef.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))}
    for s in fdef.body:
        if isinstance(s, ast.Return) and isinstance(s.value, ast.Name) and s.value.id in inner:
            return inner[s.value.id]
    return None


def _find_depends(expr, annotation=None):
    """The argument of the first Depends()/Security() call inside expr (or the annotated type for Depends())."""
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Call):
            fname = sub.func.attr if isinstance(sub.func, ast.Attribute) else getattr(sub.func, "id", "")
            if fname in ("Depends", "Security"):
                if sub.args:
                    return sub.args[0]
                ann = annotation if annotation is not None else expr
                if isinstance(ann, ast.Subscript):
                    inner = ann.slice
                    ann = inner.elts[0] if isinstance(inner, ast.Tuple) and inner.elts else inner
                return ann
    return None


def _alias_value(R, m, ann):
    """For `user: CurrentUser` where CurrentUser = Annotated[User, Depends(...)], return (value_expr, module)."""
    if R is None or m is None or ann is None:
        return None, None
    if isinstance(ann, ast.Name):
        if ann.id in m.assigns:
            return m.assigns[ann.id], m
        if ann.id in m.imports:
            r = R.dotted(m.imports[ann.id])
            if r and r[0] == "var" and r[2] in r[1].assigns:
                return r[1].assigns[r[2]], r[1]
    if isinstance(ann, ast.Attribute) and isinstance(ann.value, ast.Name):
        base = R.expr(m, ann.value)
        if base and base[0] == "mod" and ann.attr in base[1].assigns:
            return base[1].assigns[ann.attr], base[1]
    return None, None


def param_deps(fdef, R=None, m=None):
    """Depends()/Security() in a function signature: defaults, Annotated[...] and Annotated aliases
    (CurrentUser = Annotated[User, Depends(get_current_user)]). Returns (param, dep_expr, module_or_None)."""
    out = []
    if fdef is None:
        return out
    args = fdef.args
    pos = list(args.posonlyargs) + list(args.args)
    defaults = [None] * (len(pos) - len(args.defaults)) + list(args.defaults)
    pairs = list(zip(pos, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
    for a, default in pairs:
        dep, dep_mod = None, None
        if default is not None:
            dep = _find_depends(default, a.annotation)
        if dep is None and a.annotation is not None:
            dep = _find_depends(a.annotation)
        if dep is None and a.annotation is not None:
            val, vm = _alias_value(R, m, a.annotation)
            if val is not None:
                dep = _find_depends(val)
                dep_mod = vm if dep is not None else None
        if dep is not None:
            out.append((a.arg, dep, dep_mod))
    return out


def request_shape(R: Resolver, m, fdef, path, dep_names):
    body, query, upload = [], [], False
    path_params = set(re.findall(r"\{(\w+)\}", path))
    if fdef is None:
        return {}
    args = fdef.args
    for a in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
        if a.arg in ("self", "cls") or a.arg in dep_names or a.arg in path_params:
            continue
        ann = unparse(a.annotation, 60) if a.annotation is not None else ""
        if re.search(r"\b(Request|Response|BackgroundTasks|WebSocket|HTTPConnection)\b", ann):
            continue
        if "UploadFile" in ann or "File(" in ann:
            upload = True
            continue
        t = R.annotation_type(m, a.annotation) if a.annotation is not None else None
        if t and t[0] == "inst":
            body.append(t[2])
        elif ann.startswith(("list[", "List[")) and "[" in ann:
            body.append(ann)
        else:
            query.append(a.arg)
    out = {}
    if path_params:
        out["path"] = sorted(path_params)
    if query:
        out["query"] = query
    if body:
        out["body"] = ", ".join(body)
    if upload:
        out["upload"] = True
    return out


def assemble_python(R, web: PyWeb, fb: FlowBuilder, graph: Graph, entities, warnings, opts):
    flows, used_ids = [], set()
    apps = [o for o in web.objs.values() if o["kind"] == "app"]
    app_obj = apps[0] if apps else None
    for o in apps:
        fb.app_mods.add(o["module"].name)
    routes = web.mounted_routes()
    for r in routes:
        fb.router_mods.add(r["module"].name)
    fb._roles.clear()

    fw_label = {"fastapi": "FastAPI", "starlette": "Starlette", "flask": "Flask"}.get(web.framework or "", "Web")
    if app_obj or routes:
        am = app_obj["module"] if app_obj else None
        facts = []
        if app_obj and app_obj.get("title"):
            facts.append({"label": "Title", "value": app_obj["title"]})
        if app_obj and app_obj.get("docs_url"):
            facts.append({"label": "API docs", "value": app_obj["docs_url"]})
        facts.append({"label": "Endpoints", "value": str(len(routes))})
        graph.ensure("app", label="%s app" % fw_label, kind="app", tier="app", sub=am.rel if am else "",
                     summary=(am.doc if am else "") or "The %s application object: owns the routing table and the middleware stack." % fw_label,
                     refs=[{"path": am.rel, "line": app_obj["line"]}] if am else None, facts=facts, source="scan",
                     tech=[fw_label])

    # middleware chain in execution order (outermost first)
    chain = []
    if app_obj:
        for w in reversed(app_obj["wrappers"]):
            chain.append(w)
        for mw in reversed(app_obj["middleware"]):
            chain.append(mw)
    mw_nodes = []
    for mw in chain:
        nid = "mw:" + mw["name"]
        refs = None
        if mw.get("module") is not None:
            refs = [{"path": mw["module"].rel, "line": mw["line"]}]
        elif mw.get("decl") is not None:
            refs = [{"path": mw["decl"].rel, "line": mw["line"]}]
        facts = [{"label": k, "value": v} for k, v in (mw.get("kwargs") or {}).items()]
        graph.ensure(nid, label=mw["name"], kind="middleware", tier="app", summary=mw.get("doc") or "",
                     refs=refs, facts=facts, source="scan",
                     tech=[mw.get("dotted", "").split(".")[0]] if mw.get("external") and mw.get("dotted") else None)
        mw_nodes.append((nid, mw))

    for r in routes:
        m, fdef = r["module"], r["fn"]
        method, path = r["method"], r["path"]
        router_node = fb.node_for(m) or "app"
        fid = slugify(("ws" if method == "WS" else method.lower()) + " " + path)
        base, i = fid, 2
        while fid in used_ids:
            fid = "%s-%d" % (base, i)
            i += 1
        used_ids.add(fid)
        doc = ast.get_docstring(fdef) if fdef is not None else ""
        kw = r.get("kw")
        summary_kw = const_str(kw_value(kw, "summary")) if kw is not None else None
        desc_kw = const_str(kw_value(kw, "description")) if kw is not None else None
        title = summary_kw or humanize(fdef.name if fdef is not None else path)
        steps = [{"use": "ingress"}]
        prev = "app"
        is_ws = method == "WS"
        for nid, mw in mw_nodes:
            if is_ws and mw["name"] in HTTP_ONLY_MIDDLEWARE:
                continue
            steps.append({"from": prev, "to": nid, "kind": "request", "label": mw["name"], "phase": "middleware",
                          "detail": mw.get("doc") or "", "ref": (graph.nodes[nid].get("refs") or [None])[0]})
            prev = nid
        handler_label = (fdef.name + "()") if fdef is not None else "handler"
        steps.append({"from": prev, "to": router_node, "kind": "request",
                      "label": short("%s %s → %s" % ("WS" if is_ws else method, path, handler_label), 64),
                      "detail": "The router matches the method and path and picks the handler %s in %s." % (handler_label, m.rel),
                      "ref": {"path": m.rel, "line": r["line"], "symbol": handler_label}, "phase": "routing"})

        # dependencies: router-level (outer → inner), decorator-level, then signature (sub-deps first)
        auth, sessions, errors = [], [], []
        reads, writes, exts = [], [], []
        dep_steps = []
        seen_deps = set()

        def add_dep(dm, dexpr, depth=0):
            if depth > 4:
                return
            label, tm, tdef, cls, key = py_dep_target(R, dm, dexpr)
            ident = (tm.name if tm else "?", key)
            if ident in seen_deps:
                return
            seen_deps.add(ident)
            if tdef is not None:
                for _, sub, sub_mod in param_deps(tdef, R, tm):
                    add_dep(sub_mod or tm, sub, depth + 1)
            if is_session_dep(R, tm, tdef, key):
                sessions.append(label)
                return
            if tm is None or tdef is None:
                scheme = security_scheme(R, dm, dexpr)
                if scheme:
                    auth.append(scheme)
                    dep_steps.append({"from": router_node, "to": router_node, "kind": "internal",
                                      "label": short("%s: read credentials" % scheme, 52),
                                      "detail": SCHEME_DETAIL.get(scheme, "Extracts credentials from the request.")})
                    return
                auth.append(label)
                dep_steps.append({"from": router_node, "to": router_node, "kind": "internal",
                                  "label": short("Depends(%s)" % label, 52)})
                return
            role = fb.role(tm)
            if role in (None, "db"):
                return
            gnode = fb.node_for(tm) if role != "util" else router_node
            gnode = gnode or router_node
            auth.append(label)
            sub = fb.walk(tm, tdef, cls, gnode, 0, frozenset(), None)
            errors.extend(sub["errors"])
            reads.extend(t for t in sub["reads"] if t not in reads)
            writes.extend(t for t in sub["writes"] if t not in writes)
            exts.extend(e for e in sub["ext"] if e not in exts)
            ref = {"path": tm.rel, "line": tdef.lineno, "symbol": label}
            doc_ = first_para(ast.get_docstring(tdef))
            if gnode == router_node:
                dep_steps.append({"from": router_node, "to": router_node, "kind": "internal",
                                  "label": short("Depends(%s)" % label, 52), "detail": doc_, "ref": ref})
                dep_steps.extend(sub["steps"])
            elif sub["steps"]:
                dep_steps.append({"from": router_node, "to": gnode, "kind": "call",
                                  "label": short("Depends(%s)" % label, 52), "detail": doc_, "ref": ref})
                dep_steps.extend(sub["steps"])
                dep_steps.append({"from": gnode, "to": router_node, "kind": "return", "label": "allowed"})
            else:
                dep_steps.append({"from": router_node, "to": gnode, "kind": "query",
                                  "label": short("Depends(%s)" % label, 52), "detail": doc_, "ref": ref})

        for dm, dexpr in r.get("deps") or []:
            add_dep(dm, dexpr)
        for pname, dexpr, dmod in param_deps(fdef, R, m):
            add_dep(dmod or m, dexpr)
        # Flask/Django-style guard decorators on the handler
        for dec in r.get("decorators") or []:
            dexpr = dec.func if isinstance(dec, ast.Call) else dec
            tgt = R.expr(m, dexpr)
            name = unparse(dexpr, 40)
            if tgt and tgt[0] == "func":
                add_dep(m, dexpr)
            elif name and not name.endswith(("route", "get", "post", "put", "patch", "delete")):
                auth.append("@" + name)
                dep_steps.append({"from": router_node, "to": router_node, "kind": "internal", "label": short("@" + name, 52)})

        for st in dep_steps:
            st.setdefault("phase", "guards")
        steps.extend(dep_steps)
        if sessions:
            steps.append({"from": router_node, "to": router_node, "kind": "internal",
                          "label": short("DB session via %s" % sessions[0], 52),
                          "detail": "A database session is opened for this request by the %s dependency and closed after the response." % ", ".join(sessions)})
        steps.append({"from": router_node, "to": router_node, "kind": "internal", "label": short("run %s" % handler_label, 52),
                      "detail": first_para(doc) or "Handler body runs.", "ref": {"path": m.rel, "line": fdef.lineno if fdef else r["line"], "symbol": handler_label}})
        body = fb.walk(m, fdef, None, router_node, 0, frozenset(), None) if fdef is not None else {"steps": [], "errors": [], "reads": [], "writes": [], "ext": []}
        steps.extend(body["steps"])
        for st in steps:
            if "use" not in st:
                st.setdefault("phase", "handler")
        errors.extend(body["errors"])
        for t in body["reads"]:
            if t not in reads:
                reads.append(t)
        for t in body["writes"]:
            if t not in writes:
                writes.append(t)
        for e in body["ext"]:
            if e not in exts:
                exts.append(e)

        status = status_from(kw_value(kw, "status_code")) if kw is not None else None
        status = status or (101 if is_ws else 200)
        resp_model = unparse(kw_value(kw, "response_model"), 60) if kw is not None and kw_value(kw, "response_model") is not None else ""
        if not resp_model and fdef is not None and fdef.returns is not None:
            rt = unparse(fdef.returns, 60)
            if rt not in ("None", "Response", "dict", "Any"):
                resp_model = rt
        responses = [{"status": status, "description": resp_model or ("Switching Protocols · stream open" if is_ws else HTTP_REASONS.get(status, "OK"))}]
        req = request_shape(R, m, fdef, path, {p for p, _, _ in param_deps(fdef, R, m)})
        if web.framework in ("fastapi", "starlette") and (req.get("body") or req.get("query") or req.get("path")):
            responses.append({"status": 422, "description": "Request validation failed (FastAPI/Pydantic)",
                              "failsAt": router_node, "implicit": True})
        seen_err = set()
        for e in errors:
            k = (e["status"], e["description"])
            if k in seen_err:
                continue
            seen_err.add(k)
            responses.append(e)
        responses.sort(key=lambda x: (x["status"] >= 400, x["status"]))
        tags = [t for t in (r.get("tags") or []) if t]
        group = tags[-1] if tags else m.rel.split("/")[-1][:-3]
        flow = {
            "id": fid, "kind": "api", "method": method, "path": path, "title": title,
            "summary": first_para(desc_kw or doc or ""), "group": group,
            "handler": {"path": m.rel, "line": fdef.lineno if fdef else r["line"], "symbol": handler_label},
            "router": router_node, "auth": auth, "public": not auth, "request": req, "responses": responses,
            "steps": steps, "tables": {"read": reads, "write": writes}, "external": exts, "source": "scan",
        }
        if sessions:
            flow["sessions"] = sessions
        if not r.get("mounted", True):
            flow["unmounted"] = True
        if is_ws:
            flow["websocket"] = True
        flows.append(flow)

    # lifecycle (startup) flows
    if app_obj:
        lifespans = []
        ls = app_obj.get("lifespan")
        if ls is not None:
            t = R.expr(app_obj["module"], ls)
            if t and t[0] == "func":
                lifespans.append((t[1], t[1].funcs.get(t[2])))
        lifespans.extend(app_obj.get("startup") or [])
        for lm, ldef in lifespans:
            if ldef is None:
                continue
            res = fb.walk(lm, ldef, None, "app", 0, frozenset(), None)
            if not res["steps"]:
                continue
            flows.append({"id": "lifecycle-" + slugify(ldef.name), "kind": "lifecycle", "title": "App startup: " + ldef.name,
                          "summary": first_para(ast.get_docstring(ldef)) or "Runs once when the server process boots, before traffic is served.",
                          "group": "Lifecycle", "handler": {"path": lm.rel, "line": ldef.lineno, "symbol": ldef.name + "()"},
                          "steps": [{"from": "app", "to": "app", "kind": "internal", "label": "process boots", "ref": {"path": lm.rel, "line": ldef.lineno}}] + res["steps"],
                          "tables": {"read": res["reads"], "write": res["writes"]}, "external": res["ext"], "source": "scan",
                          "responses": [], "autoReturn": False})
    return flows


def find_jobs(R, mods, fb: FlowBuilder):
    """Celery / dramatiq / APScheduler / repeat_every jobs -> job flows."""
    flows = []
    for m in mods:
        if m.test:
            continue
        for fn in list(m.funcs.values()):
            kind = None
            trigger = ""
            for dec in fn.decorator_list:
                expr = dec.func if isinstance(dec, ast.Call) else dec
                name = unparse(expr, 60)
                last = name.split(".")[-1]
                if last in ("task", "shared_task", "actor", "periodic_task", "job", "scheduled_job", "repeat_every", "cron"):
                    kind = last
                    if isinstance(dec, ast.Call):
                        trigger = ", ".join(unparse(a, 30) for a in dec.args[:2]) + (
                            (" " if dec.args else "") + ", ".join("%s=%s" % (k.arg, unparse(k.value, 20)) for k in dec.keywords[:3] if k.arg))
            if not kind:
                continue
            fb._roles.pop(m.name, None)
            nid = "py:" + m.name
            if nid not in fb.g.nodes:
                parts = m.rel.split("/")
                fb.g.ensure(nid, label=parts[-1][:-3], kind="worker", tier="jobs", sub="/".join(parts[:-1]),
                            summary=m.doc, refs=[{"path": m.rel, "line": 1}], source="scan")
            res = fb.walk(m, fn, None, nid, 0, frozenset(), None)
            flows.append({"id": "job-" + slugify(m.name + "-" + fn.name), "kind": "job", "title": humanize(fn.name),
                          "summary": first_para(ast.get_docstring(fn)), "group": "Jobs",
                          "trigger": short(("@%s " % kind) + trigger, 80),
                          "handler": {"path": m.rel, "line": fn.lineno, "symbol": fn.name + "()"},
                          "steps": [{"from": nid, "to": nid, "kind": "internal", "label": "job starts (%s)" % kind,
                                     "ref": {"path": m.rel, "line": fn.lineno}}] + res["steps"],
                          "tables": {"read": res["reads"], "write": res["writes"]}, "external": res["ext"],
                          "source": "scan", "responses": [], "autoReturn": False})
    return flows


# ── Django (urls.py) ─────────────────────────────────────────────────────────

DRF_ACTIONS = {
    "list": ("GET", ""), "create": ("POST", ""), "retrieve": ("GET", "{pk}/"), "update": ("PUT", "{pk}/"),
    "partial_update": ("PATCH", "{pk}/"), "destroy": ("DELETE", "{pk}/"),
}
DRF_BASE_ACTIONS = {
    "ModelViewSet": ["list", "create", "retrieve", "update", "partial_update", "destroy"],
    "ReadOnlyModelViewSet": ["list", "retrieve"],
}
GENERIC_VIEWS = {
    "ListAPIView": ["GET"], "CreateAPIView": ["POST"], "RetrieveAPIView": ["GET"], "DestroyAPIView": ["DELETE"],
    "UpdateAPIView": ["PUT", "PATCH"], "ListCreateAPIView": ["GET", "POST"], "RetrieveUpdateAPIView": ["GET", "PUT", "PATCH"],
    "RetrieveDestroyAPIView": ["GET", "DELETE"], "RetrieveUpdateDestroyAPIView": ["GET", "PUT", "PATCH", "DELETE"],
}


def django_routes(R: Resolver, index, mods, warnings):
    """Returns list of (method, path, module, fdef, cls, line, guards) from ROOT_URLCONF."""
    root_conf = None
    middleware = []
    for m in mods:
        if m.test:
            continue
        v = m.assigns.get("ROOT_URLCONF")
        if v is not None and const_str(v):
            root_conf = const_str(v)
            mw = m.assigns.get("MIDDLEWARE")
            if isinstance(mw, (ast.List, ast.Tuple)):
                middleware = [const_str(x) for x in mw.elts if const_str(x)]
            break
    if not root_conf or root_conf not in index:
        return [], middleware
    out = []

    def conv(p):
        p = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", p or "")
        p = re.sub(r"\(\?P<(\w+)>[^)]*\)", r"{\1}", p)
        return p.replace("^", "").replace("$", "").replace("\\", "")

    def routers_in(m):
        regs = defaultdict(list)
        for node in ast.walk(m.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "register" and len(node.args) >= 2:
                if isinstance(node.func.value, ast.Name):
                    regs[node.func.value.id].append((const_str(node.args[0]) or "", node.args[1]))
        return regs

    def view_routes(m, prefix, view, depth):
        # Class.as_view() / function
        if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) and view.func.attr == "as_view":
            t = R.expr(m, view.func.value)
            if t and t[0] == "class":
                cm, cn = t[1], t[2]
                bases = [b.split(".")[-1] for b in R.class_bases(cm, cn)]
                methods = []
                for mt in ("get", "post", "put", "patch", "delete"):
                    found = R.find_method(cm, cn, mt)
                    if found:
                        methods.append((mt.upper(), found))
                if not methods:
                    for b in bases:
                        if b in GENERIC_VIEWS:
                            methods = [(x, None) for x in GENERIC_VIEWS[b]]
                            break
                for meth, found in methods:
                    out.append((meth, prefix, found[1] if found else cm, found[0] if found else None, cn, view.lineno, _drf_perms(cm, cn)))
            return
        t = R.expr(m, view)
        if t and t[0] == "func":
            fdef = t[1].funcs.get(t[2])
            methods = ["ANY"]
            for dec in fdef.decorator_list if fdef else []:
                if isinstance(dec, ast.Call) and unparse(dec.func, 30).endswith(("api_view", "require_http_methods")) and dec.args:
                    if isinstance(dec.args[0], (ast.List, ast.Tuple)):
                        methods = [str(const_str(x)).upper() for x in dec.args[0].elts if const_str(x)]
            for meth in methods:
                out.append((meth, prefix, t[1], fdef, None, view.lineno, []))

    def walk_conf(modname, prefix, depth):
        if depth > 6 or modname not in index:
            return
        m = index[modname]
        regs = routers_in(m)
        pats = []
        for node in m.tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "urlpatterns" for t in node.targets):
                pats.append(node.value)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "urlpatterns":
                pats.append(node.value)
        def flatten(pv):
            if isinstance(pv, ast.BinOp) and isinstance(pv.op, ast.Add):
                return flatten(pv.left) + flatten(pv.right)
            return [pv]

        for pv in [x for p0 in pats for x in flatten(p0)]:
            elts = []
            if isinstance(pv, (ast.List, ast.Tuple)):
                elts = pv.elts
            elif isinstance(pv, ast.Attribute) and pv.attr == "urls" and isinstance(pv.value, ast.Name):
                for rp, viewset in regs.get(pv.value.id, []):
                    viewset_routes(m, _join_path(prefix, conv(rp)), viewset)
                continue
            for el in elts:
                if not isinstance(el, ast.Call) or not el.args:
                    continue
                fname = unparse(el.func, 30).split(".")[-1]
                if fname not in ("path", "re_path", "url"):
                    continue
                route = conv(const_str(el.args[0]) or "")
                view = el.args[1] if len(el.args) > 1 else None
                full = _join_path(prefix, route)
                if isinstance(view, ast.Call) and unparse(view.func, 20).split(".")[-1] == "include" and view.args:
                    arg = view.args[0]
                    if isinstance(arg, ast.Tuple) and arg.elts:
                        arg = arg.elts[0]
                    target = const_str(arg)
                    if target:
                        walk_conf(target, full, depth + 1)
                    elif isinstance(arg, ast.Attribute) and arg.attr == "urls" and isinstance(arg.value, ast.Name):
                        for rp, viewset in regs.get(arg.value.id, []):
                            viewset_routes(m, _join_path(full, conv(rp)), viewset)
                    continue
                if view is not None:
                    view_routes(m, full, view, depth)

    def viewset_routes(m, prefix, vs_expr):
        t = R.expr(m, vs_expr)
        if not t or t[0] != "class":
            return
        cm, cn = t[1], t[2]
        bases = [b.split(".")[-1] for b in R.class_bases(cm, cn)]
        actions = set()
        for b in bases:
            actions.update(DRF_BASE_ACTIONS.get(b, []))
            for act, mix in (("list", "ListModelMixin"), ("create", "CreateModelMixin"), ("retrieve", "RetrieveModelMixin"),
                             ("update", "UpdateModelMixin"), ("destroy", "DestroyModelMixin")):
                if b == mix:
                    actions.add(act)
                    if act == "update":
                        actions.add("partial_update")
        for act in DRF_ACTIONS:
            if R.find_method(cm, cn, act):
                actions.add(act)
        perms = _drf_perms(cm, cn)
        for act in sorted(actions, key=list(DRF_ACTIONS).index):
            meth, suffix = DRF_ACTIONS[act]
            found = R.find_method(cm, cn, act)
            out.append((meth, _join_path(prefix, suffix), found[1] if found else cm, found[0] if found else None, cn, vs_expr.lineno, perms))
        cdef = cm.classes.get(cn)
        for stmt in cdef.body if cdef else []:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in stmt.decorator_list:
                    if isinstance(dec, ast.Call) and unparse(dec.func, 20).split(".")[-1] == "action":
                        detail = any(k.arg == "detail" and isinstance(k.value, ast.Constant) and k.value.value for k in dec.keywords)
                        methods = ["GET"]
                        mk = kw_value(dec, "methods")
                        if isinstance(mk, (ast.List, ast.Tuple)):
                            methods = [str(const_str(x)).upper() for x in mk.elts if const_str(x)]
                        url_path = const_str(kw_value(dec, "url_path")) or stmt.name
                        for meth in methods:
                            out.append((meth, _join_path(prefix, ("{pk}/" if detail else "") + url_path + "/"), cm, stmt, cn, stmt.lineno, perms))

    def _drf_perms(cm, cn):
        cdef = cm.classes.get(cn)
        perms = []
        for stmt in cdef.body if cdef else []:
            if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id in ("permission_classes", "authentication_classes") for t in stmt.targets):
                if isinstance(stmt.value, (ast.List, ast.Tuple)):
                    perms.extend(unparse(x, 40) for x in stmt.value.elts)
        return perms

    walk_conf(root_conf, "", 0)
    return out, middleware


def assemble_django(R, index, mods, fb: FlowBuilder, graph: Graph, warnings):
    routes, middleware = django_routes(R, index, mods, warnings)
    if not routes:
        return []
    graph.ensure("app", label="Django app", kind="app", tier="app", source="scan", tech=["Django"],
                 summary="The Django project: URLconf routing + middleware stack.")
    mw_nodes = []
    for dotted in middleware:
        name = dotted.split(".")[-1]
        nid = "mw:" + name
        graph.ensure(nid, label=name, kind="middleware", tier="app", source="scan", facts=[{"label": "Path", "value": dotted}])
        mw_nodes.append(nid)
    flows, used = [], set()
    for meth, path, m, fdef, cls, line, perms in routes:
        fb.router_mods.add(m.name)
    fb._roles.clear()
    for meth, path, m, fdef, cls, line, perms in routes:
        router_node = fb.node_for(m) or "app"
        fid = slugify(meth.lower() + " " + path)
        base, i = fid, 2
        while fid in used:
            fid = "%s-%d" % (base, i)
            i += 1
        used.add(fid)
        steps = [{"use": "ingress"}]
        prev = "app"
        for nid in mw_nodes:
            steps.append({"from": prev, "to": nid, "kind": "request", "label": graph.nodes[nid]["label"]})
            prev = nid
        hl = ("%s.%s()" % (cls, fdef.name)) if (cls and fdef is not None) else ((fdef.name + "()") if fdef is not None else (cls or "view"))
        steps.append({"from": prev, "to": router_node, "kind": "request", "label": short("%s %s → %s" % (meth, path, hl), 64),
                      "ref": {"path": m.rel, "line": fdef.lineno if fdef else line, "symbol": hl}})
        for p in perms:
            steps.append({"from": router_node, "to": router_node, "kind": "internal", "label": short("permission: " + p, 52)})
        body = fb.walk(m, fdef, cls, router_node, 0, frozenset(), None) if fdef is not None else {"steps": [], "errors": [], "reads": [], "writes": [], "ext": []}
        steps.append({"from": router_node, "to": router_node, "kind": "internal", "label": short("run " + hl, 52),
                      "detail": first_para(ast.get_docstring(fdef)) if fdef is not None else ""})
        steps.extend(body["steps"])
        reads, writes = list(body["reads"]), list(body["writes"])
        if fdef is None and cls:
            tbl = _queryset_table(R, m, cls, fb.model_map)
            if tbl:
                is_read = meth in ("GET", "HEAD")
                steps.append({"from": router_node, "to": fb.db_node(), "kind": "query", "inferred": True,
                              "label": ("read " if is_read else "write ") + tbl.split(".")[-1],
                              "tables": {"read": [tbl] if is_read else [], "write": [] if is_read else [tbl]},
                              "detail": "Generic DRF action on the view's `queryset`; there is no custom method in the code."})
                (reads if is_read else writes).append(tbl)
        is_create = meth == "POST" and (fdef is None or fdef.name == "create")
        status = 201 if is_create else 204 if meth == "DELETE" else 200
        responses = [{"status": status, "description": HTTP_REASONS.get(status)}]
        responses += body["errors"]
        flows.append({"id": fid, "kind": "api", "method": meth, "path": path, "title": humanize(fdef.name if fdef else cls or path),
                      "summary": first_para(ast.get_docstring(fdef)) if fdef is not None else "", "group": m.rel.split("/")[-2] if "/" in m.rel else m.name,
                      "handler": {"path": m.rel, "line": fdef.lineno if fdef else line, "symbol": hl}, "router": router_node,
                      "auth": perms, "public": not perms, "request": {"path": sorted(set(re.findall(r"\{(\w+)\}", path)))},
                      "responses": responses, "steps": steps, "tables": {"read": reads, "write": writes},
                      "external": body["ext"], "source": "scan"})
    return flows


def _queryset_table(R, m, cls, model_map):
    cdef = m.classes.get(cls)
    for stmt in cdef.body if cdef is not None else []:
        if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "queryset" for t in stmt.targets):
            node = stmt.value
            while isinstance(node, (ast.Attribute, ast.Call)):
                node = node.value if isinstance(node, ast.Attribute) else node.func
            r = R.expr(m, node)
            if r and r[0] == "class":
                return model_map.get((r[1].name, r[2]))
    return None


# ════════════════════════════════════════════════════════════════════════════
# Infra + deploy evidence
# ════════════════════════════════════════════════════════════════════════════

def _yaml_load(txt):
    try:
        import yaml  # type: ignore
        return list(yaml.safe_load_all(txt))
    except Exception:
        return None


TF_HINTS = {
    "aws_instance": "EC2 instance", "aws_launch_template": "EC2 launch template", "aws_autoscaling_group": "Auto Scaling group",
    "aws_security_group": "security group (firewall)", "aws_security_group_rule": "security group rule",
    "aws_vpc_security_group_ingress_rule": "security group ingress rule", "aws_lb": "load balancer", "aws_alb": "load balancer",
    "aws_lb_listener": "load balancer listener", "aws_lb_target_group": "load balancer target group",
    "aws_db_instance": "RDS database", "aws_rds_cluster": "Aurora/RDS cluster", "aws_elasticache_cluster": "ElastiCache cluster",
    "aws_elasticache_replication_group": "ElastiCache replication group", "aws_s3_bucket": "S3 bucket",
    "aws_cloudfront_distribution": "CloudFront CDN", "aws_route53_record": "Route 53 DNS record", "aws_route53_zone": "Route 53 zone",
    "aws_acm_certificate": "TLS certificate (ACM)", "aws_ecs_cluster": "ECS cluster", "aws_ecs_service": "ECS service",
    "aws_ecs_task_definition": "ECS task definition", "aws_ecr_repository": "ECR repository", "aws_lambda_function": "Lambda function",
    "aws_apigatewayv2_api": "API Gateway (HTTP API)", "aws_api_gateway_rest_api": "API Gateway (REST)", "aws_sqs_queue": "SQS queue",
    "aws_sns_topic": "SNS topic", "aws_vpc": "VPC", "aws_subnet": "subnet", "aws_nat_gateway": "NAT gateway",
    "aws_internet_gateway": "internet gateway", "aws_wafv2_web_acl": "WAF web ACL", "aws_secretsmanager_secret": "Secrets Manager secret",
    "aws_kms_key": "KMS key", "aws_cloudwatch_log_group": "CloudWatch log group", "aws_eip": "Elastic IP",
    "google_cloud_run_service": "Cloud Run service", "google_cloud_run_v2_service": "Cloud Run service",
    "google_sql_database_instance": "Cloud SQL", "google_compute_instance": "Compute Engine VM",
    "azurerm_linux_web_app": "Azure App Service", "azurerm_postgresql_flexible_server": "Azure PostgreSQL",
    "digitalocean_droplet": "DigitalOcean droplet", "kubernetes_deployment": "Kubernetes deployment",
}


def scan_infra(root: Path, files):
    ev = []

    def add(p, kind, summary, facts=None, hints=None):
        ev.append(redact_deep({"file": relp(root, p), "kind": kind, "summary": summary,
                               "facts": facts or {}, "hints": hints or []}))

    tf_types = Counter()
    for p in files:
        rel = relp(root, p)
        if is_test(rel):
            continue
        n = p.name.lower()
        try:
            if n == "dockerfile" or n.startswith("dockerfile.") or n.endswith(".dockerfile"):
                txt = read_text(p)
                froms = re.findall(r"^\s*FROM\s+(\S+)(?:\s+AS\s+(\S+))?", txt, re.M | re.I)
                expose = re.findall(r"^\s*EXPOSE\s+(.+)$", txt, re.M | re.I)
                cmds = re.findall(r"^\s*(CMD|ENTRYPOINT)\s+(.+)$", txt, re.M | re.I)
                health = re.search(r"^\s*HEALTHCHECK\b.*?(?:\n\s+.*?)*?CMD\s+(.+)$", txt, re.M | re.I)
                user = re.findall(r"^\s*USER\s+(\S+)", txt, re.M | re.I)
                cmd = cmds[-1][1].strip() if cmds else ""
                hints = []
                if len(froms) > 1:
                    hints.append("multi-stage build (%d stages)" % len(froms))
                server = _server_from_cmd(cmd)
                if server:
                    hints.append(server)
                if user:
                    hints.append("runs as non-root user '%s'" % user[-1])
                if health:
                    hints.append("container health check: " + short(health.group(1), 100))
                add(p, "dockerfile", "Container image: " + ", ".join(f[0] for f in froms),
                    {"baseImages": [f[0] for f in froms], "expose": [e.strip() for e in expose], "cmd": short(cmd, 160)}, hints)
            elif re.match(r"^(docker-)?compose([.\-][\w-]+)?\.ya?ml$", n):
                _compose(p, read_text(p), add)
            elif rel.startswith(".github/workflows/") and n.endswith((".yml", ".yaml")):
                _gh_workflow(p, read_text(p), add)
            elif n in (".gitlab-ci.yml", "bitbucket-pipelines.yml", "jenkinsfile", "azure-pipelines.yml", "cloudbuild.yaml", "cloudbuild.yml", "buildspec.yml") or rel.startswith(".circleci/"):
                txt = read_text(p)
                add(p, "ci", "CI/CD pipeline (%s)" % p.name, {}, _deploy_hints(txt))
            elif n.endswith(".json") and ("task-def" in n or "taskdef" in n or "task_definition" in n or rel.startswith(".aws/")):
                try:
                    data = json.loads(read_text(p))
                except Exception:
                    continue
                if isinstance(data, dict) and "containerDefinitions" in data:
                    _ecs_taskdef(p, data, add)
            elif n.endswith(".tf"):
                txt = read_text(p)
                res = re.findall(r'^\s*resource\s+"([\w-]+)"\s+"([\w-]+)"', txt, re.M)
                for t, _ in res:
                    tf_types[t] += 1
                rules = []
                for mo in re.finditer(r"(ingress|egress)\s*\{([^{}]*)\}", txt):
                    body = mo.group(2)
                    fp = re.search(r"from_port\s*=\s*(\d+)", body)
                    tp = re.search(r"to_port\s*=\s*(\d+)", body)
                    cidr = re.search(r"cidr_blocks\s*=\s*\[([^\]]*)\]", body)
                    sgs = re.search(r"security_groups\s*=\s*\[([^\]]*)\]", body)
                    rules.append("%s %s%s from %s" % (mo.group(1), fp.group(1) if fp else "?", ("-" + tp.group(1)) if tp and fp and tp.group(1) != fp.group(1) else "",
                                                      (cidr.group(1).strip() if cidr else (("SG " + sgs.group(1).strip()) if sgs else "?"))))
                listeners = re.findall(r'resource\s+"aws_lb_listener"[^{]*\{[^}]*?port\s*=\s*"?(\d+)"?[^}]*?protocol\s*=\s*"(\w+)"', txt, re.S)
                engines = re.findall(r'engine\s*=\s*"([\w-]+)"', txt)
                if res:
                    hints = sorted({TF_HINTS.get(t, t) for t, _ in res})
                    facts = {"resources": ["%s.%s" % r for r in res][:40]}
                    if rules:
                        facts["firewallRules"] = rules[:20]
                    if listeners:
                        facts["lbListeners"] = ["%s %s" % l for l in listeners]
                    if engines:
                        facts["dbEngines"] = sorted(set(engines))
                    add(p, "terraform", "Terraform: %d resources" % len(res), facts, hints)
            elif n.endswith((".yml", ".yaml")) and re.search(r"^apiVersion:\s*\S+", read_text(p, 400_000), re.M) and re.search(r"^kind:\s*\w+", read_text(p, 400_000), re.M):
                txt = read_text(p)
                kinds = re.findall(r"^kind:\s*(\w+)", txt, re.M)
                hosts = re.findall(r"^\s*-?\s*host:\s*([\w.\-*]+)", txt, re.M)
                images = re.findall(r"^\s*image:\s*(\S+)", txt, re.M)
                replicas = re.findall(r"^\s*replicas:\s*(\d+)", txt, re.M)
                ports = re.findall(r"^\s*(?:containerPort|port|targetPort):\s*(\d+)", txt, re.M)
                add(p, "kubernetes", "Kubernetes: " + ", ".join(sorted(set(kinds))),
                    {"kinds": kinds, "hosts": hosts[:10], "images": images[:10], "replicas": replicas[:5], "ports": sorted(set(ports))[:10]},
                    (["ingress hosts: " + ", ".join(sorted(set(hosts))[:5])] if hosts else []))
            elif (n.endswith(".conf") or n == "nginx.conf" or "nginx" in rel.lower() or "sites-" in rel.lower()) and "server" in read_text(p, 300_000) and re.search(r"\bserver\s*\{", read_text(p, 300_000)):
                txt = read_text(p)
                listens = re.findall(r"^\s*listen\s+([^;]+);", txt, re.M)
                names = re.findall(r"^\s*server_name\s+([^;]+);", txt, re.M)
                proxies = re.findall(r"^\s*proxy_pass\s+([^;]+);", txt, re.M)
                locs = re.findall(r"^\s*location\s+([^{]+)\{", txt, re.M)
                ssl = bool(re.search(r"^\s*ssl_certificate\s", txt, re.M))
                hints = []
                if proxies:
                    hints.append("reverse proxy → " + ", ".join(sorted(set(p_.strip() for p_ in proxies))[:4]))
                if ssl:
                    hints.append("terminates TLS (ssl_certificate present)")
                add(p, "nginx", "nginx config", {"listen": listens, "serverName": names, "locations": [l.strip() for l in locs][:15], "proxyPass": proxies}, hints)
            elif n == "caddyfile":
                txt = read_text(p)
                add(p, "caddy", "Caddy config", {"reverseProxy": re.findall(r"reverse_proxy\s+(\S+)", txt)}, ["Caddy reverse proxy (automatic HTTPS)"])
            elif n.endswith(".service") and "[Service]" in read_text(p, 200_000):
                txt = read_text(p)
                execs = re.findall(r"^ExecStart=(.+)$", txt, re.M)
                add(p, "systemd", "systemd unit " + p.name, {"execStart": [short(e, 160) for e in execs],
                                                            "user": re.findall(r"^User=(.+)$", txt, re.M), "restart": re.findall(r"^Restart=(.+)$", txt, re.M)},
                    [_server_from_cmd(execs[0])] if execs and _server_from_cmd(execs[0]) else [])
            elif n == "procfile":
                procs = re.findall(r"^(\w[\w-]*):\s*(.+)$", read_text(p), re.M)
                add(p, "procfile", "Procfile (Heroku-style process types)", {"processes": {k: short(v, 140) for k, v in procs}},
                    ["process '%s': %s" % (k, short(v, 80)) for k, v in procs][:6])
            elif n == "fly.toml":
                txt = read_text(p)
                add(p, "paas", "Fly.io app", {"app": re.findall(r'^app\s*=\s*"([^"]+)"', txt, re.M),
                                             "region": re.findall(r'^primary_region\s*=\s*"([^"]+)"', txt, re.M),
                                             "internalPort": re.findall(r"internal_port\s*=\s*(\d+)", txt)}, ["deployed on Fly.io"])
            elif n == "render.yaml":
                add(p, "paas", "Render blueprint", {"services": re.findall(r"^\s*-?\s*name:\s*(\S+)", read_text(p), re.M)}, ["deployed on Render"])
            elif n in ("vercel.json", "netlify.toml", "railway.json", "railway.toml", "nixpacks.toml", "app.json"):
                add(p, "paas", p.name, {}, ["platform config: " + p.name])
            elif n == "app.yaml" and "runtime" in read_text(p, 100_000):
                add(p, "paas", "Google App Engine app.yaml", {"runtime": re.findall(r"^runtime:\s*(\S+)", read_text(p), re.M)}, ["deployed on App Engine"])
            elif n in ("serverless.yml", "serverless.yaml"):
                txt = read_text(p)
                add(p, "serverless", "Serverless Framework service", {"provider": re.findall(r"^\s*name:\s*(aws|google|azure)", txt, re.M),
                                                                       "runtime": re.findall(r"^\s*runtime:\s*(\S+)", txt, re.M)[:1],
                                                                       "httpEvents": re.findall(r"(?:path|httpApi):\s*['\"]?([^'\"\n]+)", txt)[:30]},
                    ["functions deployed with the Serverless Framework"])
            elif n in ("template.yaml", "template.yml") and "AWS::Serverless" in read_text(p, 500_000):
                txt = read_text(p)
                add(p, "serverless", "AWS SAM template", {"functions": len(re.findall(r"Type:\s*AWS::Serverless::Function", txt)),
                                                          "apiPaths": re.findall(r"Path:\s*(\S+)", txt)[:30]}, ["AWS SAM (Lambda + API Gateway)"])
            elif n in ("cdk.json", "pulumi.yaml"):
                add(p, "iac", p.name, {}, ["infrastructure as code: " + ("AWS CDK" if n == "cdk.json" else "Pulumi")])
            elif n in ("ecosystem.config.js", "ecosystem.config.cjs", "pm2.config.js"):
                txt = read_text(p)
                add(p, "process-manager", "pm2 ecosystem", {"apps": re.findall(r"name\s*:\s*['\"]([^'\"]+)", txt),
                                                            "instances": re.findall(r"instances\s*:\s*['\"]?([\w-]+)", txt)}, ["Node processes managed by pm2"])
            elif n in ("supervisord.conf", "supervisor.conf") or (n.endswith(".conf") and "[program:" in read_text(p, 100_000)):
                txt = read_text(p)
                add(p, "process-manager", "supervisord", {"programs": re.findall(r"\[program:([^\]]+)\]", txt),
                                                         "commands": [short(c, 140) for c in re.findall(r"^command\s*=\s*(.+)$", txt, re.M)]}, ["processes managed by supervisord"])
            elif n == "appspec.yml":
                add(p, "deploy", "AWS CodeDeploy appspec", {"hooks": re.findall(r"^\s{2}(\w+):\s*$", read_text(p), re.M)}, ["deployed with AWS CodeDeploy"])
            elif rel.startswith(".ebextensions/"):
                add(p, "paas", "Elastic Beanstalk extension", {}, ["deployed on AWS Elastic Beanstalk"])
            elif n == "alembic.ini":
                vers = [f for f in files if "/versions/" in relp(root, f) and f.suffix == ".py" and "alembic" in relp(root, f).lower()]
                latest = sorted(relp(root, f).split("/")[-1] for f in vers)[-1:] if vers else []
                add(p, "migrations", "Alembic migrations (%d revision files)" % len(vers), {"latest": latest}, ["schema changes are versioned with Alembic"])
            elif n == "schema.prisma":
                txt = read_text(p)
                prov = re.findall(r'provider\s*=\s*"(\w+)"', txt)
                add(p, "orm", "Prisma schema", {"providers": prov, "models": len(re.findall(r"^model\s+\w+", txt, re.M))}, [])
        except Exception as exc:
            ev.append({"file": rel, "kind": "error", "summary": "could not parse (%s)" % exc.__class__.__name__, "facts": {}, "hints": []})
    if tf_types:
        ev.append({"file": "*.tf", "kind": "terraform-summary", "summary": "Terraform resource types",
                   "facts": dict(tf_types.most_common(40)), "hints": sorted({TF_HINTS.get(t, t) for t in tf_types})[:30]})
    return ev


def _server_from_cmd(cmd):
    c = cmd or ""
    if "gunicorn" in c:
        w = re.search(r"(?:-w|--workers)[ =](\d+)", c)
        k = re.search(r"(?:-k|--worker-class)[ =]\"?([\w.]+)", c)
        return "app server: gunicorn%s%s" % (", %s workers" % w.group(1) if w else "", " (%s)" % k.group(1) if k else "")
    if "uvicorn" in c:
        w = re.search(r"--workers[ =](\d+)", c)
        port = re.search(r"--port[ =]\"?(\d+)", c)
        return "app server: uvicorn (ASGI)%s%s" % (" on :" + port.group(1) if port else "", ", %s workers" % w.group(1) if w else ", 1 worker process")
    if "gunicorn" in c:
        w = re.search(r"(?:-w|--workers)[ =](\d+)", c)
        k = re.search(r"(?:-k|--worker-class)[ =]\"?([\w.]+)", c)
        return "app server: gunicorn%s%s" % (", %s workers" % w.group(1) if w else "", " (%s)" % k.group(1) if k else "")
    if "hypercorn" in c:
        return "app server: hypercorn (ASGI)"
    if "daphne" in c:
        return "app server: daphne (ASGI)"
    if re.search(r"\bnode\b|npm (run )?start|pnpm start|yarn start", c):
        return "app server: Node.js process"
    if "java" in c and "-jar" in c:
        return "app server: JVM (java -jar)"
    if "manage.py runserver" in c:
        return "app server: Django dev server (not for production)"
    return ""


def _deploy_hints(txt):
    t = txt.lower()
    hints = []
    checks = [
        ("aws-actions/configure-aws-credentials", "authenticates to AWS" + (" via OIDC role" if "role-to-assume" in t else "")),
        ("amazon-ecr-login", "logs in to Amazon ECR (container registry)"),
        ("docker build", "builds a Docker image"), ("docker/build-push-action", "builds and pushes a Docker image"),
        ("docker push", "pushes the image to a registry"),
        ("amazon-ecs-render-task-definition", "renders a new ECS task definition"),
        ("amazon-ecs-deploy-task-definition", "deploys to ECS"), ("aws ecs update-service", "deploys to ECS (update-service)"),
        ("aws ecs run-task", "runs a one-off ECS task"), ("aws ecs wait", "waits for ECS to stabilise"),
        ("rsync ", "copies code to a server with rsync"), ("scp ", "copies files to a server with scp"),
        ("appleboy/ssh-action", "runs commands on a server over SSH"), ("ssh-key-action", "installs an SSH key to reach a server"),
        ("systemctl restart", "restarts a systemd service"), ("pm2 ", "manages the Node process with pm2"),
        ("alembic upgrade", "runs Alembic migrations"), ("prisma migrate deploy", "runs Prisma migrations"),
        ("manage.py migrate", "runs Django migrations"), ("pytest", "runs pytest"), ("npm test", "runs npm tests"),
        ("terraform apply", "applies Terraform"), ("serverless deploy", "deploys with the Serverless Framework"),
        ("sam deploy", "deploys with AWS SAM"), ("cdk deploy", "deploys with AWS CDK"), ("eb deploy", "deploys to Elastic Beanstalk"),
        ("flyctl deploy", "deploys to Fly.io"), ("vercel", "deploys to Vercel"), ("heroku", "deploys to Heroku"),
        ("gcloud run deploy", "deploys to Cloud Run"), ("kubectl", "deploys to Kubernetes (kubectl)"), ("helm upgrade", "deploys with Helm"),
        ("aws s3 sync", "syncs files to S3"), ("cloudfront create-invalidation", "invalidates the CloudFront cache"),
        ("codedeploy", "deploys with AWS CodeDeploy"), ("aws lambda update-function-code", "updates a Lambda function"),
    ]
    for needle, hint in checks:
        if needle in t and hint not in hints:
            hints.append(hint)
    for unit in sorted(set(re.findall(r"systemctl\s+(?:restart|reload|start)\s+([\w@.\-]+)", txt))):
        hints.append("systemd unit: " + unit)
    for tgt in sorted(set(re.findall(r"\b([a-z_][\w-]*)@((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][\w.-]+\.[a-z]{2,})(?=[:\s])", txt))):
        hints.append("ssh target: %s@%s" % tgt)
    for d in sorted(set(re.findall(r"(/(?:var|srv|opt|home)/[\w./-]+)", txt)))[:3]:
        hints.append("server path: " + d.rstrip("/"))
    return hints


def _gh_workflow(p, txt, add):
    name = re.search(r"^name:\s*(.+)$", txt, re.M)
    trig = []
    if re.search(r"^\s*workflow_dispatch\s*:?", txt, re.M):
        trig.append("manual (workflow_dispatch)")
    mo = re.search(r"^\s*push:\s*\n((?:\s{4,}.*\n?)+)", txt, re.M)
    if mo:
        br = re.findall(r"-\s*['\"]?([\w./*-]+)", mo.group(1))
        trig.append("push" + (" to " + ", ".join(br[:5]) if br else ""))
    if re.search(r"^\s*pull_request\s*:?", txt, re.M):
        trig.append("pull_request")
    crons = re.findall(r"cron:\s*['\"]([^'\"]+)", txt)
    if crons:
        trig.append("schedule " + ", ".join(crons))
    envs = sorted(set(re.findall(r"^\s*environment:\s*([\w-]+)\s*$", txt, re.M)))
    jobs = re.findall(r"^  ([\w-]+):\s*\n(?:\s{4}.*\n)*?\s{4}name:\s*(.+)$", txt, re.M)
    uses = sorted(set(u.split("@")[0] for u in re.findall(r"uses:\s*([\w./-]+(?:@[\w.-]+)?)", txt)))
    hints = _deploy_hints(txt)
    facts = {"triggers": trig, "uses": uses[:20]}
    if envs:
        facts["environments"] = envs
    if jobs:
        facts["jobs"] = ["%s: %s" % (j, n.strip()) for j, n in jobs][:10]
    secrets = sorted(set(re.findall(r"secrets\.([A-Z0-9_]+)", txt)))
    if secrets:
        facts["secretNames"] = secrets[:30]
    add(p, "ci-workflow", "GitHub Actions: " + (name.group(1).strip() if name else p.name), facts, hints)


def _ecs_taskdef(p, data, add):
    conts = []
    hints = []
    compat = data.get("requiresCompatibilities") or []
    if "FARGATE" in compat:
        hints.append("ECS on Fargate (AWS runs the servers; you run containers)")
    for c in data.get("containerDefinitions") or []:
        lc = c.get("logConfiguration") or {}
        opts = lc.get("options") or {}
        hc = (c.get("healthCheck") or {}).get("command") or []
        conts.append({
            "name": c.get("name"), "ports": [pm.get("containerPort") for pm in c.get("portMappings") or []],
            "healthCheck": short(" ".join(map(str, hc)), 160), "logDriver": lc.get("logDriver"),
            "logGroup": opts.get("awslogs-group"), "envNames": [e.get("name") for e in c.get("environment") or []][:40],
            "secretNames": [s.get("name") for s in c.get("secrets") or []][:60],
            "command": c.get("command"), "cpu": c.get("cpu"), "memory": c.get("memory") or c.get("memoryReservation"),
        })
        if lc.get("logDriver") == "awslogs":
            hints.append("container logs → CloudWatch Logs" + (" (%s)" % opts.get("awslogs-group") if opts.get("awslogs-group") else ""))
        if c.get("secrets"):
            hints.append("%d secrets injected at task start (Secrets Manager / SSM)" % len(c.get("secrets")))
        if c.get("portMappings"):
            hints.append("container listens on " + ", ".join(str(pm.get("containerPort")) for pm in c["portMappings"]))
    facts = {"family": data.get("family"), "launchType": compat, "cpu": data.get("cpu"), "memory": data.get("memory"),
             "networkMode": data.get("networkMode"), "containers": conts}
    for role_key in ("taskRoleArn", "executionRoleArn"):
        if data.get(role_key):
            facts[role_key.replace("Arn", "")] = str(data[role_key]).split("/")[-1]
    add(p, "ecs-task-definition", "ECS task definition: %s" % data.get("family"), facts, hints)


def _compose(p, txt, add):
    services = {}
    docs = _yaml_load(txt)
    if docs and isinstance(docs[0], dict) and isinstance(docs[0].get("services"), dict):
        for name, s in docs[0]["services"].items():
            if not isinstance(s, dict):
                continue
            services[name] = {"image": s.get("image"), "build": bool(s.get("build")), "ports": [str(x) for x in (s.get("ports") or [])],
                              "dependsOn": list(s.get("depends_on") or []) if not isinstance(s.get("depends_on"), dict) else list(s.get("depends_on").keys())}
    else:
        block = re.search(r"^services:\s*\n((?:[ \t]+.*\n?|\s*\n)+)", txt, re.M)
        if block:
            cur = None
            for line in block.group(1).splitlines():
                m1 = re.match(r"^  ([\w.-]+):\s*$", line)
                if m1:
                    cur = m1.group(1)
                    services[cur] = {"image": None, "build": False, "ports": [], "dependsOn": []}
                    continue
                if cur is None:
                    continue
                mi = re.match(r"^\s{4}image:\s*(\S+)", line)
                if mi:
                    services[cur]["image"] = mi.group(1).strip("'\"")
                if re.match(r"^\s{4}build:", line):
                    services[cur]["build"] = True
                mp = re.match(r"^\s{6}-\s*['\"]?([\d.:]+)", line)
                if mp:
                    services[cur]["ports"].append(mp.group(1))
    hints = []
    for name, s in services.items():
        img = (s.get("image") or "").lower()
        for key, desc in (("postgres", "PostgreSQL"), ("mysql", "MySQL"), ("mariadb", "MariaDB"), ("mongo", "MongoDB"),
                          ("redis", "Redis"), ("memcached", "Memcached"), ("rabbitmq", "RabbitMQ"), ("kafka", "Kafka"),
                          ("elasticsearch", "Elasticsearch"), ("opensearch", "OpenSearch"), ("minio", "MinIO (S3-compatible)"),
                          ("localstack", "LocalStack (local AWS)"), ("nginx", "nginx"), ("traefik", "Traefik"), ("caddy", "Caddy")):
            if key in img:
                hints.append("service '%s' runs %s" % (name, desc))
                break
        else:
            if s.get("build"):
                hints.append("service '%s' is built from this repo" % name)
    add(p, "compose", "docker compose: %d services" % len(services), {"services": services}, hints)


def scan_env_names(root, files, mods):
    names = defaultdict(list)

    def add(name, src):
        if name and re.match(r"^[A-Z][A-Z0-9_]{1,80}$", name) and len(names[name]) < 3:
            names[name].append(src)

    for p in files:
        n = p.name.lower()
        if n.startswith(".env") and n.endswith(SAFE_ENV_SUFFIX):
            for i, line in enumerate(read_text(p).splitlines(), 1):
                mo = re.match(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=", line)
                if mo:
                    add(mo.group(1), "%s:%d" % (relp(root, p), i))
    for m in mods:
        if m.test:
            continue
        for node in ast.walk(m.tree):
            if isinstance(node, ast.Call):
                fn = unparse(node.func, 40)
                if fn in ("os.getenv", "os.environ.get", "getenv", "environ.get", "env", "config") and node.args:
                    add(const_str(node.args[0]), "%s:%d" % (m.rel, node.lineno))
            elif isinstance(node, ast.Subscript) and unparse(node.value, 20) in ("os.environ", "environ"):
                add(const_str(node.slice), "%s:%d" % (m.rel, node.lineno))
            elif isinstance(node, ast.ClassDef) and any("BaseSettings" in unparse(b, 60) for b in node.bases):
                prefix = ""
                for stmt in node.body:
                    if isinstance(stmt, ast.ClassDef) and stmt.name == "Config":
                        for s2 in stmt.body:
                            if isinstance(s2, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "env_prefix" for t in s2.targets):
                                prefix = const_str(s2.value) or ""
                    if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "model_config" for t in stmt.targets):
                        for sub in ast.walk(stmt.value):
                            if isinstance(sub, ast.keyword) and sub.arg == "env_prefix":
                                prefix = const_str(sub.value) or prefix
                for stmt in node.body:
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and not stmt.target.id.startswith("_"):
                        alias = None
                        if isinstance(stmt.value, ast.Call):
                            alias = const_str(kw_value(stmt.value, "alias") or kw_value(stmt.value, "validation_alias") or kw_value(stmt.value, "env"))
                        add((alias or (prefix + stmt.target.id)).upper(), "%s:%d" % (m.rel, stmt.lineno))
    for p in files:
        if p.suffix in (".js", ".ts", ".mjs", ".cjs", ".go", ".java", ".kt", ".rb", ".php", ".cs") and not is_test(relp(root, p)):
            txt = read_text(p, 600_000)
            for rx in (r"process\.env\.([A-Z][A-Z0-9_]+)", r"process\.env\[['\"]([A-Z][A-Z0-9_]+)",
                       r"os\.Getenv\(\"([A-Z][A-Z0-9_]+)", r"System\.getenv\(\"([A-Z][A-Z0-9_]+)",
                       r"ENV\[['\"]([A-Z][A-Z0-9_]+)", r"\benv\(['\"]([A-Z][A-Z0-9_]+)",
                       r"GetEnvironmentVariable\(\"([A-Z][A-Z0-9_]+)"):
                for mo in re.finditer(rx, txt):
                    add(mo.group(1), relp(root, p))
    return [{"name": k, "sources": v} for k, v in sorted(names.items())][:500]


def scan_docs(root, files):
    out = []
    for p in files:
        rel = relp(root, p)
        if p.suffix.lower() not in (".md", ".mdx", ".rst", ".txt") or is_test(rel):
            continue
        low = rel.lower()
        if not (rel.count("/") == 0 or low.startswith(("docs/", "doc/", "documentation/")) or
                re.search(r"architect|deploy|infra|runbook|ops|setup|handover|onboard|design|adr", low)):
            continue
        if p.name.lower() in ("license.md", "changelog.md", "code_of_conduct.md"):
            continue
        if p.suffix.lower() == ".txt" and not re.search(r"readme|notes|architect|deploy|design", p.name, re.I):
            continue
        txt = read_text(p, 400_000)
        heads = re.findall(r"^#{1,3}\s+(.+)$", txt, re.M)[:8]
        out.append({"file": rel, "headings": [short(h, 70) for h in heads], "bytes": len(txt)})
    out.sort(key=lambda d: (0 if re.search(r"readme|architect|deploy|infra", d["file"], re.I) else 1, d["file"]))
    return out[:60]


# ════════════════════════════════════════════════════════════════════════════
# Polyglot (non-Python) integration
# ════════════════════════════════════════════════════════════════════════════

JS_SDKS = {
    "pg": ("db:main", None), "postgres": ("db:main", None), "mysql2": ("db:main", None), "mysql": ("db:main", None),
    "@prisma/client": ("db:main", None), "typeorm": ("db:main", None), "sequelize": ("db:main", None), "knex": ("db:main", None),
    "drizzle-orm": ("db:main", None), "@neondatabase/serverless": ("db:main", None), "better-sqlite3": ("db:main", None),
    "mongoose": ("db:mongodb", ("MongoDB", "nosql", "data")), "mongodb": ("db:mongodb", ("MongoDB", "nosql", "data")),
    "redis": ("cache:redis", ("Redis", "cache", "data")), "ioredis": ("cache:redis", ("Redis", "cache", "data")),
    "@upstash/redis": ("cache:redis", ("Redis (Upstash)", "cache", "data")),
    "bullmq": ("queue:bullmq", ("BullMQ (Redis queue)", "queue", "data")), "bull": ("queue:bullmq", ("Bull (Redis queue)", "queue", "data")),
    "amqplib": ("queue:rabbitmq", ("RabbitMQ", "queue", "data")), "kafkajs": ("queue:kafka", ("Kafka", "queue", "data")),
    "@aws-sdk/client-s3": ("store:s3", ("Amazon S3", "storage", "data")), "@aws-sdk/client-ses": ("ext:aws-ses", ("Amazon SES", "email", "external")),
    "@aws-sdk/client-sesv2": ("ext:aws-ses", ("Amazon SES", "email", "external")), "@aws-sdk/client-sqs": ("queue:sqs", ("Amazon SQS", "queue", "data")),
    "@aws-sdk/client-sns": ("ext:aws-sns", ("Amazon SNS", "external", "external")), "@aws-sdk/client-dynamodb": ("db:dynamodb", ("Amazon DynamoDB", "nosql", "data")),
    "@aws-sdk/lib-dynamodb": ("db:dynamodb", ("Amazon DynamoDB", "nosql", "data")), "@aws-sdk/client-lambda": ("ext:aws-lambda", ("AWS Lambda", "function", "external")),
    "@aws-sdk/client-kms": ("ext:aws-kms", ("AWS KMS", "kms", "external")), "@aws-sdk/client-secrets-manager": ("ext:aws-secrets-manager", ("AWS Secrets Manager", "secrets", "external")),
    "aws-sdk": ("ext:aws", ("AWS", "external", "external")), "stripe": ("ext:stripe", ("Stripe", "payment", "external")),
    "openai": ("ext:openai", ("OpenAI API", "llm", "external")), "@anthropic-ai/sdk": ("ext:anthropic", ("Anthropic API", "llm", "external")),
    "@google/genai": ("ext:google-genai", ("Google Gen AI (Gemini)", "llm", "external")), "@google/generative-ai": ("ext:google-genai", ("Google Gen AI (Gemini)", "llm", "external")),
    "nodemailer": ("ext:smtp", ("SMTP server", "email", "external")), "@sendgrid/mail": ("ext:sendgrid", ("SendGrid", "email", "external")),
    "twilio": ("ext:twilio", ("Twilio", "sms", "external")), "firebase-admin": ("ext:firebase", ("Firebase", "external", "external")),
    "@sentry/node": ("ext:sentry", ("Sentry", "monitoring", "external")), "resend": ("ext:resend", ("Resend", "email", "external")),
    "@elastic/elasticsearch": ("search:elasticsearch", ("Elasticsearch", "search", "data")), "algoliasearch": ("search:algolia", ("Algolia", "search", "external")),
    "@clerk/clerk-sdk-node": ("ext:clerk", ("Clerk", "auth-provider", "external")), "auth0": ("ext:auth0", ("Auth0", "auth-provider", "external")),
}


def assemble_polyglot(root, files, graph: Graph, db_label, warnings, existing_ids):
    try:
        import atlas_polyglot  # type: ignore
    except Exception:
        return [], [], []
    try:
        res = atlas_polyglot.extract(root, files)
    except Exception as exc:
        warnings.append("polyglot extractor failed: %s" % exc)
        return [], [], []
    warnings.extend(res.get("warnings") or [])
    routes = res.get("routes") or []
    imports = res.get("imports") or {}
    flows = []
    if routes and "app" not in graph.nodes:
        fw = (res.get("frameworks") or ["web"])[0]
        graph.ensure("app", label="%s app" % fw.capitalize(), kind="app", tier="app", source="scan", tech=[fw],
                     summary="The %s application: routing table + middleware." % fw)

    def file_role(rel):
        low = rel.lower()
        if re.search(r"(^|/)(models?|entities|schemas?|types|dto|interfaces)(/|\.)", low):
            return None
        if re.search(r"(^|/)(middlewares?|guards?|interceptors?)(/|\.)", low):
            return ("guard", "api")
        if re.search(r"(^|/)(repositor(y|ies)|repos?|dao|data)(/|\.)", low):
            return ("repository", "domain")
        if re.search(r"(^|/)(jobs?|workers?|queues?|tasks?|cron)(/|\.)", low):
            return ("worker", "jobs")
        if re.search(r"(^|/)(utils?|helpers?|lib|common|shared)(/|\.)", low):
            return ("module", "domain")
        return ("service", "domain")

    def file_node(rel, kind, tier):
        nid = "src:" + rel
        parts = rel.split("/")
        graph.ensure(nid, label=re.sub(r"\.\w+$", "", parts[-1]), kind=kind, tier=tier, sub="/".join(parts[:-1]) or ".",
                     refs=[{"path": rel, "line": 1}], source="scan")
        return nid

    def sdk_steps(src_node, rel, lst):
        for pkg in (imports.get(rel) or {}).get("external", []):
            hit = JS_SDKS.get(pkg)
            if not hit:
                continue
            nid, meta = hit
            if nid == "db:main":
                graph.ensure("db:main", label=db_label or "Database", kind="database", tier="data", source="scan")
            else:
                label, kind, tier = meta
                graph.ensure(nid, label=label, kind=kind, tier=tier, source="scan")
            lst.append({"from": src_node, "to": nid, "kind": "query", "label": "uses " + pkg, "inferred": "imports"})

    used = set(existing_ids)
    route_files = {r.get("file") or "" for r in routes}
    for rel in route_files:
        file_node(rel, "router", "api")
    for r in routes:
        rel = r.get("file") or ""
        fnode = file_node(rel, "router", "api")
        meth = (r.get("method") or "ANY").upper()
        fid = slugify(("ws" if meth == "WS" else meth.lower()) + " " + (r.get("path") or "/"))
        base, i = fid, 2
        while fid in used:
            fid = "%s-%d" % (base, i)
            i += 1
        used.add(fid)
        hl = (r.get("handler") + "()") if r.get("handler") else "inline handler"
        steps = [{"use": "ingress"},
                 {"from": "app", "to": fnode, "kind": "request", "label": short("%s %s → %s" % (meth, r.get("path"), hl), 64),
                  "ref": {"path": rel, "line": r.get("line") or 1, "symbol": hl}},
                 {"from": fnode, "to": fnode, "kind": "internal", "label": "run " + hl, "ref": {"path": rel, "line": r.get("line") or 1}}]
        sdk_steps(fnode, rel, steps)
        for dep in [d for d in ((imports.get(rel) or {}).get("internal") or []) if d not in route_files][:6]:
            role = file_role(dep)
            if not role or is_test(dep):
                continue
            dnode = file_node(dep, *role)
            sub = []
            sdk_steps(dnode, dep, sub)
            if sub:
                steps.append({"from": fnode, "to": dnode, "kind": "call", "label": "may call " + dep.split("/")[-1], "inferred": "imports"})
                steps.extend(sub)
                steps.append({"from": dnode, "to": fnode, "kind": "return", "label": "returns", "inferred": "imports"})
            else:
                steps.append({"from": fnode, "to": dnode, "kind": "query", "label": "may call " + dep.split("/")[-1], "inferred": "imports"})
        flows.append({"id": fid, "kind": "api", "method": meth, "path": r.get("path") or "/", "title": humanize(r.get("handler") or r.get("path") or ""),
                      "group": r.get("group") or rel.split("/")[-1], "handler": {"path": rel, "line": r.get("line") or 1, "symbol": hl},
                      "router": fnode, "auth": [], "public": True, "request": {"path": sorted(set(re.findall(r"\{(\w+)\}", r.get("path") or "")))},
                      "responses": [{"status": 101 if meth == "WS" else 200, "description": "OK"}], "steps": steps,
                      "tables": {"read": [], "write": []}, "external": [], "source": "scan", "inferredSteps": True,
                      "framework": r.get("framework")})
    return flows, res.get("entities") or [], res.get("frameworks") or []


# ════════════════════════════════════════════════════════════════════════════
# Tiers + final model
# ════════════════════════════════════════════════════════════════════════════

DEFAULT_TIERS = [
    {"id": "clients", "label": "Clients", "description": "Who calls the backend."},
    {"id": "edge", "label": "Edge & DNS", "description": "Name resolution, CDN, WAF, API gateway."},
    {"id": "network", "label": "Network & security", "description": "Firewalls, VPC, load balancers, reverse proxies."},
    {"id": "compute", "label": "Compute", "description": "Machines, containers and processes that run the code."},
    {"id": "app", "label": "Application", "description": "The web framework app object and its middleware chain."},
    {"id": "api", "label": "API layer", "description": "Routers / controllers and the guards (dependencies) that protect them.", "collapsed": True},
    {"id": "domain", "label": "Business logic", "description": "Services, repositories and adapters called by handlers.", "collapsed": True},
    {"id": "jobs", "label": "Background work", "description": "Workers, schedulers and async jobs."},
    {"id": "data", "label": "Data stores", "description": "Databases, caches, queues, object storage."},
    {"id": "external", "label": "Third-party services", "description": "External APIs and managed services the code calls."},
    {"id": "delivery", "label": "Delivery", "description": "Source control, CI/CD, registries."},
]


def build_edges(flows):
    agg = {}
    for f in flows:
        seen = set()
        for s in f.get("steps") or []:
            if "use" in s or s.get("kind") in ("internal", "return", "response", "error"):
                continue
            a, b = s.get("from"), s.get("to")
            if not a or not b or a == b:
                continue
            key = (a, b)
            e = agg.get(key)
            if e is None:
                e = agg[key] = {"id": "%s->%s" % (a, b), "from": a, "to": b, "kind": "sync", "flows": 0, "source": "scan"}
            if s.get("kind") == "async" or s.get("lane") == "async":
                e["kind"] = "async"
            if s.get("inferred"):
                e["inferred"] = True
            if key not in seen:
                e["flows"] += 1
                seen.add(key)
    for e in agg.values():
        if e["to"].startswith(("db:", "cache:", "store:", "queue:", "search:")) and e["kind"] != "async":
            e["kind"] = "data"
    return sorted(agg.values(), key=lambda e: -e["flows"])


def main(argv=None):
    ap = argparse.ArgumentParser(description="backend-atlas scanner")
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--out", default=None, help="output directory (default <repo>/.atlas)")
    ap.add_argument("--depth", type=int, default=4, help="max call depth to follow from a handler")
    ap.add_argument("--max-steps", type=int, default=60, help="max steps per flow (before ingress/response)")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    t0 = time.time()
    root = Path(args.repo).resolve()
    out_dir = Path(args.out).resolve() if args.out else root / ".atlas"
    out_dir.mkdir(parents=True, exist_ok=True)
    warnings = []

    files, truncated = discover(root)
    if truncated:
        warnings.append("file discovery stopped at %d files; large repo — results are partial" % len(files))
    langs = Counter()
    for p in files:
        ext = p.suffix.lower()
        if ext in (".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".rb", ".php", ".cs", ".rs", ".scala", ".ex", ".exs"):
            langs[ext.lstrip(".")] += 1
    deps, managers = parse_manifests(root, files)
    frameworks = set(detect_frameworks(deps))
    db_label = detect_db_engine(deps)

    # Python deep analysis
    index, mods = build_py_index(root, files, warnings)
    R = Resolver(index)
    entities, model_map = extract_entities(mods, R)
    if model_map and not db_label:
        db_label = "Database"
    graph = Graph()
    web = PyWeb(R, mods, warnings).discover()
    fb = FlowBuilder(R, web, model_map, graph, db_label, max_depth=args.depth, max_steps=args.max_steps)
    flows = []
    try:
        flows += assemble_python(R, web, fb, graph, entities, warnings, args)
    except Exception as exc:  # keep going: partial results beat none
        import traceback
        warnings.append("python route analysis failed: %s" % exc)
        warnings.append(traceback.format_exc(limit=3))
    if not any(f["kind"] == "api" for f in flows):
        try:
            flows += assemble_django(R, index, mods, fb, graph, warnings)
        except Exception as exc:
            warnings.append("django analysis failed: %s" % exc)
    try:
        flows += find_jobs(R, mods, fb)
    except Exception as exc:
        warnings.append("job discovery failed: %s" % exc)
    if web.framework:
        frameworks.add(web.framework)

    # Other languages
    poly_flows, poly_entities, poly_fw = assemble_polyglot(root, files, graph, db_label, warnings, {f["id"] for f in flows})
    flows += poly_flows
    frameworks.update(poly_fw)
    for e in poly_entities:
        e.setdefault("source", "schema")
        entities.append(e)

    # default client + ingress placeholder
    if flows:
        graph.ensure("client", label="Client", kind="client", tier="clients", source="scan", confidence="assumed",
                     summary="Whoever calls the API. Replace with the real clients (web app, mobile, partners) in atlas.json.")
        if "app" not in graph.nodes:
            graph.ensure("app", label="App", kind="app", tier="app", source="scan")
    if entities and "db:main" not in graph.nodes and model_map:
        graph.ensure("db:main", label=db_label or "Database", kind="database", tier="data", source="scan",
                     summary="Primary database (detected from the ORM/driver in use).")
    if "db:main" in graph.nodes:
        n = graph.nodes["db:main"]
        n["facts"] = [{"label": "Tables (models)", "value": str(len(entities))}]
        if db_label:
            n["tech"] = [db_label]

    infra = scan_infra(root, files)
    if "db:main" in graph.nodes and graph.nodes["db:main"].get("label") in ("Database", None):
        prov = [p for e in infra if e.get("kind") == "orm" for p in (e.get("facts") or {}).get("providers") or []]
        names = {"postgresql": "PostgreSQL", "postgres": "PostgreSQL", "mysql": "MySQL", "sqlite": "SQLite",
                 "sqlserver": "SQL Server", "mongodb": "MongoDB", "cockroachdb": "CockroachDB"}
        engine = next((names[p] for p in prov if p in names), None)
        if engine:
            graph.nodes["db:main"]["label"] = engine
            graph.nodes["db:main"]["tech"] = [engine, "Prisma"]
            db_label = engine
    edges = build_edges(flows)
    # node usage counts (helps the overlay author prioritise)
    usage = Counter()
    for f in flows:
        for nid in {s.get("to") for s in f.get("steps") or [] if s.get("to")} | {s.get("from") for s in f.get("steps") or [] if s.get("from")}:
            usage[nid] += 1
    for nid, n in graph.nodes.items():
        n["flowCount"] = usage.get(nid, 0)

    external = sorted({(n["id"], n["label"], n["kind"]) for n in graph.nodes.values()
                       if n.get("tier") in ("external", "data") and n["id"] != "db:main"})
    env_names = scan_env_names(root, files, mods)
    docs = scan_docs(root, files)

    api_flows = [f for f in flows if f["kind"] == "api"]
    model = {
        "tiers": DEFAULT_TIERS,
        "nodes": sorted(graph.nodes.values(), key=lambda n: (n.get("tier", ""), n["id"])),
        "edges": edges,
        "flows": flows,
        "entities": entities,
        "segments": {"ingress": [{"from": "client", "to": "app", "kind": "request", "label": "HTTP request",
                                  "detail": "Placeholder hop. Replace the 'ingress' segment in atlas.json with the real path "
                                            "(DNS → firewall → load balancer → server → app)."}]},
    }
    scan = {
        "scanner": {"name": "backend-atlas", "version": VERSION, "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "repoRoot": root.as_posix(), "durationMs": int((time.time() - t0) * 1000)},
        "project": {"name": root.name, "languages": dict(langs.most_common()), "frameworks": sorted(frameworks),
                    "packageManagers": managers, "dependencies": deps, "database": db_label},
        "inventory": {"infra": infra, "envVars": env_names, "external": [{"id": i, "label": l, "kind": k} for i, l, k in external],
                      "docs": docs},
        "model": model,
        "warnings": warnings[:200],
    }
    out_file = out_dir / "scan.json"
    out_file.write_text(json.dumps(scan, indent=1, ensure_ascii=False), encoding="utf-8")

    if not args.quiet:
        print_summary(scan, out_file)
    return 0


def print_summary(scan, out_file):
    p = scan["project"]
    model = scan["model"]
    nodes = model["nodes"]
    flows = model["flows"]
    kinds = Counter(f["kind"] for f in flows)
    api = [f for f in flows if f["kind"] == "api"]
    by_kind = Counter(n["kind"] for n in nodes)
    lines = []
    lines.append("backend-atlas scan · %s  (%.1fs)" % (p["name"], scan["scanner"]["durationMs"] / 1000))
    lines.append("  stack      %s" % (" · ".join(p["frameworks"]) or "unknown") + (" · db: %s" % p["database"] if p.get("database") else ""))
    if api:
        avg = sum(len(f["steps"]) for f in api) / max(1, len(api))
        unmounted = sum(1 for f in api if f.get("unmounted"))
        ws = sum(1 for f in api if f.get("websocket"))
        lines.append("  endpoints  %d API flows (avg %.0f steps)%s%s" % (len(api), avg,
                     ", %d websocket" % ws if ws else "", ", %d unmounted" % unmounted if unmounted else ""))
    other = ", ".join("%d %s" % (v, k) for k, v in kinds.items() if k != "api")
    if other:
        lines.append("  other      " + other)
    lines.append("  code nodes " + ", ".join("%d %s" % (v, k) for k, v in by_kind.most_common() if k in
                                               ("router", "guard", "service", "repository", "module", "middleware", "worker")))
    lines.append("  data       %d tables/entities" % len(model["entities"]) +
                 "".join(", %s" % n["label"] for n in nodes if n.get("tier") == "data"))
    ext = [n["label"] for n in nodes if n.get("tier") == "external"]
    if ext:
        lines.append("  external   " + ", ".join(ext))
    inv = scan["inventory"]
    if inv["infra"]:
        lines.append("  infra evidence (read these files before writing atlas.json):")
        for e in inv["infra"][:14]:
            hint = "; ".join(e["hints"][:4])
            lines.append("    - %s — %s%s" % (e["file"], e["summary"], (" — " + hint) if hint else ""))
        if len(inv["infra"]) > 14:
            lines.append("    … %d more in scan.json → inventory.infra" % (len(inv["infra"]) - 14))
    else:
        lines.append("  infra evidence: none found (no Dockerfile/CI/IaC). Ask the user how it is deployed.")
    lines.append("  env vars   %d names (scan.json → inventory.envVars)" % len(inv["envVars"]))
    if inv["docs"]:
        lines.append("  docs       " + ", ".join(d["file"] for d in inv["docs"][:8]) + (" …" if len(inv["docs"]) > 8 else ""))
    if scan["warnings"]:
        lines.append("  warnings   %d (scan.json → warnings); first: %s" % (len(scan["warnings"]), short(scan["warnings"][0], 110)))
    size = out_file.stat().st_size
    lines.append("  wrote      %s (%.1f MB)" % (out_file.as_posix(), size / 1e6))
    lines.append("next: curate <out>/atlas.json (infra, clients, ingress, key flows), then run build.py")
    print("\n".join(lines))


if __name__ == "__main__":
    sys.exit(main())
