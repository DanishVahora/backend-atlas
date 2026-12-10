# Shop API

FastAPI service behind the shop.example.com storefront (a React app). Runs on a single EC2 instance:
nginx terminates TLS (Let's Encrypt) and proxies to gunicorn with 4 uvicorn workers, managed by systemd.
Postgres is on Amazon RDS. Card payments go to the payments provider's API.

Deploys: every push to `main` rsyncs the repo to the instance and restarts the `shop-api` service.
