# Example: Full Stack FastAPI Template

The [live demo](https://danishvahora.github.io/backend-atlas/) is this overlay applied to [fastapi/full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template) at commit `a79cf1cd4c4b3884b24a9361844726736ae423fb` (MIT License, © Sebastián Ramírez).

`atlas.json` is what an agent writes on top of the scan: the Docker Compose topology (Traefik, the backend container, PostgreSQL, Adminer), the ingress path every request takes, and stories plus failure causes for the key endpoints. Everything else, including all 24 endpoint traces and both tables, comes from `scan.py`.

## Reproduce it

```bash
git clone https://github.com/fastapi/full-stack-fastapi-template.git
cd full-stack-fastapi-template
git checkout a79cf1cd4c4b3884b24a9361844726736ae423fb

python3 ../backend-atlas/skills/backend-atlas/scripts/scan.py . --out .atlas
cp ../backend-atlas/examples/full-stack-fastapi-template/atlas.json .atlas/
python3 ../backend-atlas/skills/backend-atlas/scripts/build.py .atlas --open
```

The published page was built with `--source-url https://github.com/fastapi/full-stack-fastapi-template/blob/<commit>` so code references open on GitHub instead of in a local editor.
