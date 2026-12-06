"""
AI Phishing Detection System - FastAPI Backend
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .routers import detect_router, history_router, model_router

app = FastAPI(
    title="AI Phishing Detection API",
    description="Detect phishing URLs and emails using machine learning.",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

# CORS — allow the React dev server
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount routers under /api prefix
app.include_router(detect_router, prefix="/api")
app.include_router(history_router, prefix="/api")
app.include_router(model_router, prefix="/api")


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "AI Phishing Detection API"}


@app.get("/")
async def root():
    return JSONResponse({
        "message": "AI Phishing Detection API is running.",
        "docs": "/api/docs",
        "health": "/api/health",
    })
