from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from typing import Any, Dict

from fastapi import FastAPI, File, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.analyzer import analyze_email
from app.distilbert_model import initialize_distilbert_model

logger = logging.getLogger(__name__)

MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(1_048_576)))  # 1 MB default

# In development, a permissive CORS policy is convenient.
# FastAPI/Starlette allow wildcard origins only when credentials are disabled.
# See docs: allow_credentials=True cannot be combined with wildcard origins.
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]

if not ALLOWED_ORIGINS:
    ALLOWED_ORIGINS = ["*"]


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting Email Threat Analyzer backend...")

    # Force model initialization at backend startup, not on first request.
    model = initialize_distilbert_model(verbose=True, warmup=True)
    app.state.distilbert_model = model
    app.state.model_ready = model is not None

    if app.state.model_ready:
        logger.info("DistilBERT model preloaded and ready.")
    else:
        logger.warning("DistilBERT model did not initialize successfully.")

    yield

    logger.info("Shutting down Email Threat Analyzer backend...")


app = FastAPI(
    title="Email Threat Analyzer API",
    description="Analyzes emails for phishing and suspicious content using rule-based and AI signals.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class EmailRequest(BaseModel):
    email_text: str = Field(
        ..., min_length=1, description="Raw email text or .eml content"
    )


@app.get("/")
async def root() -> Dict[str, str]:
    return {"message": "Email Threat Analyzer API is running"}


@app.get("/health")
async def health() -> Dict[str, Any]:
    model = getattr(app.state, "distilbert_model", None)
    return {
        "status": "ok",
        "model_ready": bool(getattr(app.state, "model_ready", False)),
        "model_path": str(model.model_path) if model is not None else None,
        "device": str(model.device) if model is not None else None,
    }


@app.post("/analyze")
async def analyze(request: EmailRequest) -> Dict[str, Any]:
    email_text = (request.email_text or "").strip()
    if not email_text:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email content cannot be empty",
        )

    try:
        return analyze_email(email_text)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Email analysis failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {exc}",
        ) from exc


@app.post("/analyze-file")
async def analyze_file(file: UploadFile = File(...)) -> Dict[str, Any]:
    filename = file.filename or ""
    if not filename.lower().endswith((".txt", ".eml")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .txt or .eml files are allowed",
        )

    try:
        content_bytes = await file.read()
        if not content_bytes:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty",
            )

        if len(content_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File too large (max {MAX_UPLOAD_BYTES} bytes)",
            )

        email_text = content_bytes.decode("utf-8", errors="replace").strip()
        if not email_text:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file did not contain readable email text",
            )

        return analyze_email(email_text)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("File analysis failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"File analysis failed: {exc}",
        ) from exc
