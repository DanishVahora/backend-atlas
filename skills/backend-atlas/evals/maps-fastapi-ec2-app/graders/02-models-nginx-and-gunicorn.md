---
type: llm
focus: trace
weight: 1
---

.atlas/atlas.json contains a reverse-proxy node for nginx and a process node for gunicorn (4 workers), and its ingress segment passes through both before ending at the app node
