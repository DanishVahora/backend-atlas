# Contributing to Backend Atlas

Thanks for helping. The most valuable contributions are concrete: a stack or pattern the scanner misses, a trace that came out wrong, or a concept card that could explain something better.

## Reporting a missed pattern

Open an issue with the **"Stack or pattern not detected"** template and include the smallest code that reproduces it, for example:

```python
# routes registered like this are not found
router = APIRouter(prefix=settings.PREFIX)
```

Please don't paste private code or secrets. A few lines that show the shape of the pattern are enough.

## Development setup

No dependencies: Python 3.9+ and, for the viewer syntax check, Node.js.

```bash
git clone https://github.com/DanishVahora/backend-atlas.git
cd backend-atlas
python -m unittest discover -s tests -v
```

Try your change on a real project:

```bash
python3 skills/backend-atlas/scripts/scan.py /path/to/a/backend --out /tmp/atlas
python3 skills/backend-atlas/scripts/build.py /tmp/atlas --open
```

`build.py /tmp/atlas --show "POST /api/items"` prints one flow's steps, which is the fastest way to check a trace.

## Where things live

| Path | What it is |
|---|---|
| `skills/backend-atlas/SKILL.md` | The workflow the agent follows |
| `skills/backend-atlas/scripts/scan.py` | Static analysis: Python frameworks, infra evidence, the auto model |
| `skills/backend-atlas/scripts/atlas_polyglot.py` | Routes, entities and imports for non-Python stacks (`--selftest` runs its fixtures) |
| `skills/backend-atlas/scripts/build.py` | Merge, validation, redaction, rendering |
| `skills/backend-atlas/assets/viewer.html` | The interactive page (vanilla JS, no build step) |
| `skills/backend-atlas/assets/concepts.json` | The Learn glossary |
| `skills/backend-atlas/references/` | Docs the agent reads: overlay format, infra investigation, writing flows |
| `skills/backend-atlas/evals/` | Test cases for `claude plugin eval` |
| `examples/` | Curated overlays for public projects (the live demo uses one) |
| `tests/` | Unit and end-to-end tests run in CI |

## Pull requests

- Keep the scripts dependency-free and compatible with Python 3.9.
- Add or extend a test in `tests/` for scanner changes, ideally with a tiny fixture.
- For viewer changes, check light and dark themes, sketch and clean styles, and a narrow window.
- Never add code that executes the scanned project or makes network calls.

## Releasing

Update `CHANGELOG.md`, tag `vX.Y.Z`, and publish a GitHub release. Plugin users get updates with `claude plugin update backend-atlas@backend-atlas`.
