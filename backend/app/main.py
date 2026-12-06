from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .config import settings
from .database import Base, engine
from .routers import auth, campaigns, dashboard, investigation, submissions, iocs, detection, multimodal

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=f"{settings.app_name} API",
    version=settings.app_version,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(submissions.router)
app.include_router(investigation.router)
app.include_router(dashboard.router)
app.include_router(campaigns.router)
app.include_router(iocs.router)
app.include_router(detection.router)
app.include_router(multimodal.router)


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "app_name": settings.app_name,
        "org_name": settings.org_name,
        "report_address": settings.report_address,
        "version": settings.app_version,
    }


@app.get("/api/config")
def public_config():
    return {
        "org_name": settings.org_name,
        "report_address": settings.report_address,
        "app_name": settings.app_name,
        "version": settings.app_version,
    }
