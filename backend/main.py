from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import os

from vulnex_core import init_core, router as core_router

app = FastAPI(
    title="VULNEX API",
    description="Authorization-first vulnerability assessment platform",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in os.environ.get("VULNEX_FRONTEND_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3002,http://127.0.0.1:3002").split(",") if origin.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.get("/")
def home():
    return {"message": "VULNEX API", "status": "online"}


@app.get("/health")
def health():
    return {"status": "healthy", "service": "VULNEX API"}


init_core()
app.include_router(core_router)
