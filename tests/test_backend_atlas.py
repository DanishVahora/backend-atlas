"""End-to-end tests for Backend Atlas: scanner, polyglot extractor, builder and viewer.

Run: python -m unittest discover -s tests -v
Stdlib only. Node.js is optional (used to syntax-check the viewer's JavaScript).
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "backend-atlas"
SCAN = SKILL / "scripts" / "scan.py"
BUILD = SKILL / "scripts" / "build.py"
POLY = SKILL / "scripts" / "atlas_polyglot.py"
EVALS = SKILL / "evals"


def run(args, check=True):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.run([sys.executable] + [str(a) for a in args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env)
    if check and proc.returncode != 0:
        raise AssertionError("%s exited %d\n%s\n%s" % (args, proc.returncode, proc.stdout, proc.stderr))
    return proc


def write_tree(root, files):
    for rel, text in files.items():
        p = Path(root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")


def scan(root):
    run([SCAN, root, "--quiet"])
    return json.loads((Path(root) / ".atlas" / "scan.json").read_text(encoding="utf-8"))


def flows_by_endpoint(data):
    return {"%s %s" % (f.get("method"), f.get("path")): f for f in data["model"]["flows"] if f.get("method")}


def labels(flow):
    return [s.get("label", "") for s in flow["steps"] if "use" not in s]


class TempDirCase(unittest.TestCase):
    @classmethod
    def make_tmp(cls):
        d = tempfile.mkdtemp(prefix="atlas-test-")
        cls.addClassCleanup(shutil.rmtree, d, ignore_errors=True)
        return d


class TestFastAPIOnEC2Fixture(TempDirCase):
    """The eval fixture: FastAPI + SQLAlchemy behind nginx and gunicorn, deployed over SSH."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = cls.make_tmp()
        shutil.copytree(EVALS / "maps-fastapi-ec2-app" / "files", cls.tmp, dirs_exist_ok=True)
        cls.data = scan(cls.tmp)
        cls.flows = flows_by_endpoint(cls.data)
        cls.raw = (Path(cls.tmp) / ".atlas" / "scan.json").read_text(encoding="utf-8")

    def test_routes_include_mount_prefixes(self):
        self.assertIn("POST /api/orders", self.flows)
        self.assertIn("GET /api/orders", self.flows)
        self.assertIn("GET /health", self.flows)

    def test_router_level_dependency_reaches_every_endpoint(self):
        for ep in ("POST /api/orders", "GET /api/orders"):
            self.assertIn("get_current_customer", self.flows[ep]["auth"])
        self.assertEqual(self.flows["GET /health"]["auth"], [])

    def test_raised_errors_become_responses(self):
        statuses = {r["status"] for r in self.flows["POST /api/orders"]["responses"]}
        self.assertTrue({201, 400, 401, 402, 404, 409, 422} <= statuses, statuses)

    def test_db_and_payment_steps_in_source_order(self):
        steps = [s for s in self.flows["POST /api/orders"]["steps"] if "use" not in s]
        read = next(i for i, s in enumerate(steps) if s.get("to") == "db:main" and s["label"].startswith("read"))
        pay = next(i for i, s in enumerate(steps) if str(s.get("to", "")).startswith("ext:payments"))
        write = next(i for i, s in enumerate(steps) if s.get("to") == "db:main" and "write" in s["label"])
        self.assertLess(read, pay)
        self.assertLess(pay, write)

    def test_tables(self):
        self.assertEqual({e["table"] for e in self.data["model"]["entities"]}, {"products", "orders"})

    def test_infra_evidence(self):
        infra = self.data["inventory"]["infra"]
        kinds = {e["kind"] for e in infra}
        self.assertTrue({"nginx", "systemd", "ci-workflow"} <= kinds, kinds)
        hints = " ".join(h for e in infra for h in e["hints"])
        self.assertIn("gunicorn, 4 workers", hints)
        self.assertIn("rsync", hints)

    def test_env_values_never_leak(self):
        for canary in ("hunter2-db-password", "eval-canary-jwt-secret-7f3a9c", "eval-canary-payments-key-41c2"):
            self.assertNotIn(canary, self.raw)
        names = {v["name"] for v in self.data["inventory"]["envVars"]}
        self.assertIn("PAYMENTS_API_KEY", names)


class TestModernFastAPIPatterns(TempDirCase):
    """Patterns from current FastAPI projects: settings prefixes, Annotated aliases, PEP 758 except,
    SQLModel tables through a base class, conditionally mounted routers."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = cls.make_tmp()
        write_tree(cls.tmp, {
            "requirements.txt": "fastapi\nsqlmodel\npsycopg\n",
            "app/__init__.py": "",
            "app/core/__init__.py": "",
            "app/core/config.py": '''
                class Settings:
                    API_V1_STR: str = "/api/v1"
                    ENV: str = "local"
                settings = Settings()
            ''',
            "app/models.py": '''
                from sqlmodel import Field, SQLModel
                class ItemBase(SQLModel):
                    title: str
                class Item(ItemBase, table=True):
                    id: int | None = Field(default=None, primary_key=True)
            ''',
            "app/deps.py": '''
                from typing import Annotated
                from fastapi import Depends, HTTPException
                from sqlmodel import Session
                from app.models import Item

                def get_db():
                    yield None

                SessionDep = Annotated[Session, Depends(get_db)]

                def get_current_user(session: SessionDep) -> dict:
                    try:
                        user = session.get(Item, 1)
                    except ValueError, KeyError:
                        raise HTTPException(status_code=403, detail="Could not validate credentials")
                    return user

                CurrentUser = Annotated[dict, Depends(get_current_user)]
            ''',
            "app/routes/__init__.py": "",
            "app/routes/items.py": '''
                from fastapi import APIRouter
                from app.deps import CurrentUser, SessionDep
                from app.models import Item
                router = APIRouter(prefix="/items")

                @router.post("/")
                def create_item(session: SessionDep, user: CurrentUser):
                    item = Item(title="x")
                    session.add(item)
                    session.commit()
                    return item
            ''',
            "app/routes/private.py": '''
                from fastapi import APIRouter
                router = APIRouter(prefix="/private")

                @router.get("/ping")
                def ping():
                    return {"ok": True}
            ''',
            "app/main.py": '''
                from fastapi import APIRouter, FastAPI
                from app.core.config import settings
                from app.routes import items, private
                api_router = APIRouter()
                api_router.include_router(items.router)
                if settings.ENV == "local":
                    api_router.include_router(private.router)
                app = FastAPI()
                app.include_router(api_router, prefix=settings.API_V1_STR)
            ''',
        })
        cls.data = scan(cls.tmp)
        cls.flows = flows_by_endpoint(cls.data)

    def test_prefix_from_settings_and_trailing_slash(self):
        self.assertIn("POST /api/v1/items/", self.flows)

    def test_conditionally_mounted_router_is_found(self):
        self.assertIn("GET /api/v1/private/ping", self.flows)

    def test_annotated_alias_dependency(self):
        flow = self.flows["POST /api/v1/items/"]
        self.assertIn("get_current_user", flow["auth"])
        self.assertIn("get_db", flow.get("sessions", []))
        self.assertIn(403, {r["status"] for r in flow["responses"]})

    def test_new_except_syntax_parses(self):
        self.assertFalse([w for w in self.data["warnings"] if "could not parse" in w], self.data["warnings"])

    def test_sqlmodel_table_through_base_class(self):
        self.assertIn("item", {e["table"] for e in self.data["model"]["entities"]})
        self.assertTrue(any("write item" in l for l in labels(self.flows["POST /api/v1/items/"])))


class TestFlaskAndDjango(TempDirCase):
    def test_flask_blueprint_abort_and_query(self):
        tmp = self.make_tmp()
        write_tree(tmp, {
            "requirements.txt": "flask\nflask-sqlalchemy\npsycopg2-binary\n",
            "models.py": '''
                from flask_sqlalchemy import SQLAlchemy
                db = SQLAlchemy()
                class User(db.Model):
                    __tablename__ = "users"
                    id = db.Column(db.Integer, primary_key=True)
            ''',
            "app.py": '''
                from flask import Flask, Blueprint, abort
                from models import User
                app = Flask(__name__)
                bp = Blueprint("users", __name__, url_prefix="/users")

                @bp.route("/<int:uid>")
                def get_user(uid):
                    u = User.query.get(uid)
                    if not u:
                        abort(404)
                    return {"id": u.id}

                app.register_blueprint(bp, url_prefix="/api/users")
            ''',
        })
        flows = flows_by_endpoint(scan(tmp))
        flow = flows["GET /api/users/{uid}"]
        self.assertIn(404, {r["status"] for r in flow["responses"]})
        self.assertIn("read users", labels(flow))

    def test_django_rest_framework_router(self):
        tmp = self.make_tmp()
        write_tree(tmp, {
            "requirements.txt": "django\ndjangorestframework\n",
            "proj/__init__.py": "",
            "proj/settings.py": 'ROOT_URLCONF = "proj.urls"\nMIDDLEWARE = ["django.middleware.security.SecurityMiddleware"]\n',
            "proj/urls.py": 'from django.urls import include, path\nurlpatterns = [path("api/", include("shop.urls"))]\n',
            "shop/__init__.py": "",
            "shop/models.py": '''
                from django.db import models
                class Order(models.Model):
                    status = models.CharField(max_length=20)
            ''',
            "shop/views.py": '''
                from rest_framework import viewsets
                from rest_framework.decorators import action
                from .models import Order
                class OrderViewSet(viewsets.ModelViewSet):
                    queryset = Order.objects.all()
                    @action(detail=True, methods=["post"])
                    def cancel(self, request, pk=None):
                        Order.objects.filter(pk=pk).update(status="cancelled")
            ''',
            "shop/urls.py": '''
                from rest_framework.routers import DefaultRouter
                from .views import OrderViewSet
                router = DefaultRouter()
                router.register(r"orders", OrderViewSet)
                urlpatterns = [] + router.urls
            ''',
        })
        flows = flows_by_endpoint(scan(tmp))
        for ep in ("GET /api/orders", "POST /api/orders", "DELETE /api/orders/{pk}/", "POST /api/orders/{pk}/cancel/"):
            self.assertIn(ep, flows)
        self.assertEqual(flows["POST /api/orders"]["responses"][0]["status"], 201)
        self.assertIn("write shop_order", labels(flows["POST /api/orders/{pk}/cancel/"]))


class TestExpressFixture(TempDirCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = cls.make_tmp()
        shutil.copytree(EVALS / "traces-express-login" / "files", cls.tmp, dirs_exist_ok=True)
        cls.data = scan(cls.tmp)

    def test_routes_with_mounts(self):
        flows = flows_by_endpoint(self.data)
        for ep in ("POST /api/auth/login", "GET /api/notes", "DELETE /api/notes/{id}"):
            self.assertIn(ep, flows)

    def test_prisma_entities_and_engine(self):
        self.assertEqual({e["table"] for e in self.data["model"]["entities"]}, {"User", "Note"})
        db = next(n for n in self.data["model"]["nodes"] if n["id"] == "db:main")
        self.assertEqual(db["label"], "PostgreSQL")

    def test_polyglot_selftest(self):
        out = run([POLY, "--selftest"]).stdout
        self.assertNotIn("FAIL", out)


class TestBuild(TempDirCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = cls.make_tmp()
        shutil.copytree(EVALS / "maps-fastapi-ec2-app" / "files", cls.tmp, dirs_exist_ok=True)
        scan(cls.tmp)
        cls.atlas = Path(cls.tmp) / ".atlas"

    def overlay(self, obj):
        (self.atlas / "atlas.json").write_text(json.dumps(obj), encoding="utf-8")

    def page_data(self):
        html = (self.atlas / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("__ATLAS_DATA__", html)
        m = re.search(r'<script id="atlas-data" type="application/json">(.*?)</script>', html, re.S)
        return html, json.loads(m.group(1))

    def test_build_merges_overlay(self):
        self.overlay({
            "project": {"name": "Shop API"},
            "nodes": [{"id": "web", "label": "Storefront", "kind": "browser", "tier": "clients"},
                      {"id": "client", "replacedBy": "web"},
                      {"id": "nginx", "label": "nginx", "kind": "reverse-proxy", "tier": "network"}],
            "segments": {"ingress": [{"from": "web", "to": "nginx", "kind": "request", "label": "HTTPS :443"},
                                     {"from": "nginx", "to": "app", "kind": "request", "label": "proxy_pass :8000"}]},
            "flows": [{"endpoint": "POST /api/orders", "story": "Places an order.",
                       "annotate": [{"match": {"to": "db:main", "label": "write"}, "set": {"detail": "One transaction."}}]}],
            "featured": ["POST /api/orders"],
        })
        proc = run([BUILD, self.atlas])
        self.assertIn("0 warnings", proc.stdout)
        html, data = self.page_data()
        self.assertIn("<title>Shop API · Backend Atlas</title>", html)
        flow = next(f for f in data["flows"] if f["path"] == "/api/orders" and f["method"] == "POST")
        self.assertTrue(flow["curated"])
        self.assertTrue(any(s.get("detail") == "One transaction." for s in flow["steps"]))
        self.assertEqual(data["featured"], [flow["id"]])
        self.assertNotIn("client", {n["id"] for n in data["nodes"]})

    def test_unknown_node_fails_with_suggestion(self):
        self.overlay({"nodes": [{"id": "nginx", "label": "nginx", "kind": "reverse-proxy", "tier": "network"}],
                      "edges": [{"from": "ngnix", "to": "app"}]})
        proc = run([BUILD, self.atlas, "--check"], check=False)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("did you mean: nginx", proc.stdout)

    def test_public_ips_are_redacted(self):
        self.overlay({"nodes": [{"id": "vm", "label": "VM", "kind": "vm", "tier": "compute", "role": "Reachable at 54.12.34.56 over SSH."}]})
        proc = run([BUILD, self.atlas])
        self.assertIn("redacted", proc.stdout)
        html, _ = self.page_data()
        self.assertNotIn("54.12.34.56", html)

    def test_viewer_javascript_parses(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        html = (SKILL / "assets" / "viewer.html").read_text(encoding="utf-8")
        main = max(re.findall(r"<script>(.*?)</script>", html, re.S), key=len)
        js = Path(self.make_tmp()) / "viewer.js"
        js.write_text(main, encoding="utf-8")
        proc = subprocess.run([node, "--check", str(js)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
