"""Shop API: FastAPI application entrypoint."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import orders, health

app = FastAPI(title="Shop API")
app.add_middleware(CORSMiddleware, allow_origins=["https://shop.example.com"], allow_methods=["*"], allow_headers=["*"])
app.include_router(health.router)
app.include_router(orders.router, prefix="/api")
