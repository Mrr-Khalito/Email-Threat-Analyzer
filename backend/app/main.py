from __future__ import annotations

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager, suppress
from typing import Any, Dict

from fastapi import FastAPI, File, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.analyzer import analyze_email
from app.distilbert_model import initialize_distilbert_model, shutdown_distilbert_model

logger = logging.getLogger(__name__)

# -----------------------------
# Configuration
# -----------------------------
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(1_048_576)))
MAX_EMAIL_TEXT_CHARS = int(os.getenv("MAX_EMAIL_TEXT_CHARS", str(250_000)))

MODEL_STARTUP_TIMEOUT_SECONDS = int(os.getenv("MODEL_STARTUP_TIMEOUT_SECONDS", "180"))
MODEL_REQUEST_WAIT_SECONDS = int(os.getenv("MODEL_REQUEST_WAIT_SECONDS", "30"))
MODEL_VERBOSE = os.getenv("MODEL_VERBOSE", "false").lower() in {
    "1",
    "true",
    "yes",
    "on",
}
MODEL_WARMUP = os.getenv("MODEL_WARMUP", "true").lower() in {"1", "true", "yes", "on"}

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


# -----------------------------
# Schemas
# -----------------------------
class EmailRequest(BaseModel):
    email_text: str = Field(
        ..., min_length=1, description="Raw email text or .eml content"
    )


# -----------------------------
# Helpers
# -----------------------------
def _model_status(app: FastAPI) -> str:
    if getattr(app.state, "model_ready", False):
        return "ready"
    if getattr(app.state, "model_loading", False):
        return "loading"
    if getattr(app.state, "model_error", None):
        return "error"
    return "not_loaded"


async def _load_model(app: FastAPI) -> None:
    app.state.model_loading = True
    app.state.model_error = None
    app.state.model_started_at = time.monotonic()

    try:
        model = await asyncio.to_thread(
            initialize_distilbert_model,
            MODEL_VERBOSE,
            MODEL_WARMUP,
        )
        app.state.distilbert_model = model
        app.state.model_ready = model is not None

        if app.state.model_ready:
            logger.info("DistilBERT model preloaded and ready.")
        else:
            app.state.model_error = "Model initialization returned None."
            logger.warning("DistilBERT model did not initialize successfully.")

    except Exception as exc:
        app.state.distilbert_model = None
        app.state.model_ready = False
        app.state.model_error = str(exc)
        logger.exception("Failed to initialize DistilBERT model")

    finally:
        app.state.model_loading = False
        app.state.model_finished_at = time.monotonic()


async def _wait_for_model_ready(app: FastAPI, timeout_seconds: int) -> None:
    deadline = time.monotonic() + timeout_seconds

    while time.monotonic() < deadline:
        if getattr(app.state, "model_ready", False):
            return

        task = getattr(app.state, "model_task", None)
        if task is not None and task.done():
            break

        if getattr(app.state, "model_error", None):
            break

        await asyncio.sleep(0.2)

    if getattr(app.state, "model_ready", False):
        return

    error = getattr(app.state, "model_error", None)
    if error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Model failed to load: {error}",
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Model is still loading. Please retry shortly.",
    )


async def _run_analysis(email_text: str) -> Dict[str, Any]:
    return await asyncio.to_thread(analyze_email, email_text)


# -----------------------------
# Lifespan
# -----------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting Email Threat Analyzer backend...")

    app.state.distilbert_model = None
    app.state.model_ready = False
    app.state.model_loading = False
    app.state.model_error = None
    app.state.model_task = None
    app.state.model_started_at = None
    app.state.model_finished_at = None

    model_task = asyncio.create_task(_load_model(app))
    app.state.model_task = model_task

    try:
        await asyncio.wait_for(
            asyncio.shield(model_task),
            timeout=MODEL_STARTUP_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        logger.warning(
            "Model startup exceeded %s seconds; backend will continue while loading in background.",
            MODEL_STARTUP_TIMEOUT_SECONDS,
        )
    except Exception:
        logger.exception("Unexpected error while preloading model")

    try:
        yield
    finally:
        logger.info("Shutting down Email Threat Analyzer backend...")

        task = getattr(app.state, "model_task", None)
        if task is not None and not task.done():
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

        shutdown_distilbert_model()


# -----------------------------
# App
# -----------------------------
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


# -----------------------------
# Routes
# -----------------------------
@app.get("/")
async def root() -> Dict[str, str]:
    return {"message": "Email Threat Analyzer API is running"}


@app.get("/health")
async def health() -> Dict[str, Any]:
    model = getattr(app.state, "distilbert_model", None)

    return {
        "status": "ok",
        "model_status": _model_status(app),
        "model_ready": bool(getattr(app.state, "model_ready", False)),
        "model_loading": bool(getattr(app.state, "model_loading", False)),
        "model_error": getattr(app.state, "model_error", None),
        "model_path": (
            str(model.model_path)
            if model is not None and hasattr(model, "model_path")
            else None
        ),
        "device": (
            str(model.device)
            if model is not None and hasattr(model, "device")
            else None
        ),
        "uptime_seconds": (
            round(time.monotonic() - app.state.model_started_at, 2)
            if getattr(app.state, "model_started_at", None) is not None
            else None
        ),
    }


@app.get("/ready")
async def ready() -> Dict[str, Any]:
    if not getattr(app.state, "model_ready", False):
        error = getattr(app.state, "model_error", None)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=error or "Model is not ready yet",
        )
    return {"status": "ready"}


@app.post("/analyze")
async def analyze(request: EmailRequest) -> Dict[str, Any]:
    email_text = (request.email_text or "").strip()

    if not email_text:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email content cannot be empty",
        )

    if len(email_text) > MAX_EMAIL_TEXT_CHARS:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Email content too large (max {MAX_EMAIL_TEXT_CHARS} characters)",
        )

    await _wait_for_model_ready(app, MODEL_REQUEST_WAIT_SECONDS)

    try:
        return await _run_analysis(email_text)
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

    await _wait_for_model_ready(app, MODEL_REQUEST_WAIT_SECONDS)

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

        if len(email_text) > MAX_EMAIL_TEXT_CHARS:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Email content too large (max {MAX_EMAIL_TEXT_CHARS} characters)",
            )

        return await _run_analysis(email_text)

    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("File analysis failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"File analysis failed: {exc}",
        ) from exc
