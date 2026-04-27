from __future__ import annotations

import asyncio
import logging
import multiprocessing as mp
import multiprocessing.resource_tracker as rt
import os
import threading
import time
import warnings
from contextlib import asynccontextmanager, suppress
from typing import Any, Dict, Optional

from fastapi import FastAPI, File, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.analyzer import analyze_email
from app.distilbert_model import initialize_distilbert_model, shutdown_distilbert_model

logger = logging.getLogger(__name__)

# Python 3.13 + reloader teardown can emit noisy semaphore leak warnings even
# after resources are reclaimed. Keep shutdown logs clean and deterministic.
warnings.filterwarnings(
    "ignore",
    message=r"resource_tracker: There appear to be \d+ leaked semaphore objects to clean up at shutdown",
    category=UserWarning,
)

_SEMAPHORE_TRACKER_LOCK = threading.Lock()
_TRACKED_SEMAPHORES: set[str] = set()


def _install_resource_tracker_hooks() -> None:
    """Track semaphore registrations so we can proactively unregister leftovers."""
    try:
        import multiprocessing.resource_tracker as rt
    except Exception:
        return

    if getattr(rt, "_mailguard_semaphore_hook_installed", False):
        return

    original_register = rt.register
    original_unregister = rt.unregister

    def _register(name: str, rtype: str) -> None:
        try:
            if rtype == "semaphore" and name:
                with _SEMAPHORE_TRACKER_LOCK:
                    _TRACKED_SEMAPHORES.add(str(name))
        except Exception:
            pass
        original_register(name, rtype)


_MAILGUARD_SEMAPHORE_HOOK_INSTALLED = False


def install_semaphore_tracker_hook() -> None:
    global _MAILGUARD_SEMAPHORE_HOOK_INSTALLED

    if _MAILGUARD_SEMAPHORE_HOOK_INSTALLED:
        return

    import multiprocessing.resource_tracker as rt

    original_unregister = rt.unregister
    original_register = rt.register

    def _register(name: str, rtype: str) -> None:
        return original_register(name, rtype)

    def _unregister(name: str, rtype: str) -> None:
        try:
            if rtype == "semaphore" and name:
                with _SEMAPHORE_TRACKER_LOCK:
                    _TRACKED_SEMAPHORES.discard(str(name))
        except Exception:
            pass

        return original_unregister(name, rtype)

    # Patch safely (mypy-safe overrides)
    rt.register = _register  # type: ignore[assignment]
    rt.unregister = _unregister  # type: ignore[assignment]

    _MAILGUARD_SEMAPHORE_HOOK_INSTALLED = True


def _drain_tracked_semaphores() -> None:
    """Best-effort unregister for semaphores still tracked at process shutdown."""
    try:
        import multiprocessing.resource_tracker as rt
    except Exception:
        return

    with _SEMAPHORE_TRACKER_LOCK:
        names = list(_TRACKED_SEMAPHORES)

    if not names:
        return

    for name in names:
        try:
            rt.unregister(name, "semaphore")
        except Exception:
            continue

    with _SEMAPHORE_TRACKER_LOCK:
        _TRACKED_SEMAPHORES.clear()


_install_resource_tracker_hooks()

# ---------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return int(float(raw))
    except Exception:
        return default


MAX_UPLOAD_BYTES = max(1, _env_int("MAX_UPLOAD_BYTES", 1_048_576))
MAX_EMAIL_TEXT_CHARS = max(1, _env_int("MAX_EMAIL_TEXT_CHARS", 250_000))

MODEL_STARTUP_TIMEOUT_SECONDS = max(1, _env_int("MODEL_STARTUP_TIMEOUT_SECONDS", 180))
MODEL_REQUEST_WAIT_SECONDS = max(1, _env_int("MODEL_REQUEST_WAIT_SECONDS", 30))
MODEL_VERBOSE = _env_bool("MODEL_VERBOSE", False)
MODEL_WARMUP = _env_bool("MODEL_WARMUP", True)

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

API_TITLE = os.getenv("API_TITLE", "MailGuardAI API")
API_VERSION = os.getenv("API_VERSION", "1.0.0")

# ---------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------


class EmailRequest(BaseModel):
    email_text: str = Field(
        ..., min_length=1, description="Raw email text or the contents of an .eml file"
    )


# ---------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------


def _model_status(app: FastAPI) -> str:
    if getattr(app.state, "model_ready", False):
        return "ready"
    if getattr(app.state, "model_loading", False):
        return "loading"
    if getattr(app.state, "model_error", None):
        return "error"
    return "not_loaded"


def _model_info(app: FastAPI) -> Dict[str, Any]:
    model = getattr(app.state, "distilbert_model", None)
    return {
        "model_path": (
            str(model.model_path)
            if model is not None and getattr(model, "model_path", None) is not None
            else None
        ),
        "device": str(getattr(model, "device", None)) if model is not None else None,
        "available": (
            bool(getattr(model, "available", False)) if model is not None else False
        ),
        "threshold": (
            float(getattr(model, "threshold", 0.0)) if model is not None else None
        ),
        "max_length": (
            int(getattr(model, "max_length", 0)) if model is not None else None
        ),
        "load_error": getattr(model, "load_error", None) if model is not None else None,
    }


def _cleanup_multiprocessing_children() -> None:
    """Best-effort cleanup for child processes created by runtime dependencies."""
    try:
        children = mp.active_children()
    except Exception:
        return

    for child in children:
        try:
            child.join(timeout=0.2)
            if child.is_alive():
                child.terminate()
                child.join(timeout=0.5)
        except Exception:
            continue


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
        app.state.model_ready = bool(
            model is not None and getattr(model, "available", False)
        )

        if app.state.model_ready:
            logger.info("DistilBERT model preloaded and ready.")
        else:
            reason = getattr(model, "load_error", None) if model is not None else None
            app.state.model_error = (
                reason or "Model initialization returned unavailable."
            )
            logger.warning("DistilBERT model is unavailable: %s", app.state.model_error)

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
    return await analyze_email(email_text)


def _decode_upload_bytes(data: bytes) -> str:
    if not data:
        return ""

    # Keep the first pass permissive for raw .eml messages.
    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            text = data.decode(encoding)
            if text.strip():
                return text
        except Exception:
            continue

    return data.decode("utf-8", errors="replace")


async def _extract_email_text_from_upload(file: UploadFile) -> str:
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

    email_text = _decode_upload_bytes(content_bytes).strip()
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

    return email_text


# ---------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting MailGuardAI backend...")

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
            "Model startup exceeded %s seconds; continuing while loading in background.",
            MODEL_STARTUP_TIMEOUT_SECONDS,
        )
    except Exception:
        logger.exception("Unexpected error while preloading model")

    try:
        yield
    finally:
        logger.info("Shutting down MailGuardAI backend...")

        task = getattr(app.state, "model_task", None)
        if task is not None and not task.done():
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

        shutdown_distilbert_model()
        await asyncio.to_thread(_drain_tracked_semaphores)
        await asyncio.to_thread(_cleanup_multiprocessing_children)


# ---------------------------------------------------------------------
# App
# ---------------------------------------------------------------------

app = FastAPI(
    title=API_TITLE,
    description=(
        "Analyzes emails for phishing and suspicious content using "
        "rule-based and AI signals."
    ),
    version=API_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------


@app.get("/")
async def root() -> Dict[str, str]:
    return {"message": "MailGuardAI API is running"}


@app.get("/health")
async def health() -> Dict[str, Any]:
    model = getattr(app.state, "distilbert_model", None)
    return {
        "status": "ok",
        "model_status": _model_status(app),
        "model_ready": bool(getattr(app.state, "model_ready", False)),
        "model_loading": bool(getattr(app.state, "model_loading", False)),
        "model_error": getattr(app.state, "model_error", None),
        "uptime_seconds": (
            round(time.monotonic() - app.state.model_started_at, 2)
            if getattr(app.state, "model_started_at", None) is not None
            else None
        ),
        "model": _model_info(app),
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


@app.get("/version")
async def version() -> Dict[str, str]:
    return {"version": API_VERSION}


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
        email_text = await _extract_email_text_from_upload(file)
        return await _run_analysis(email_text)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("File analysis failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"File analysis failed: {exc}",
        ) from exc
    finally:
        with suppress(Exception):
            await file.close()


@app.post("/analyze-text")
async def analyze_text(request: EmailRequest) -> Dict[str, Any]:
    # Explicit alias for clients that prefer text semantics.
    return await analyze(request)


@app.get("/model")
async def model_status() -> Dict[str, Any]:
    return {
        "status": _model_status(app),
        "ready": bool(getattr(app.state, "model_ready", False)),
        "loading": bool(getattr(app.state, "model_loading", False)),
        "error": getattr(app.state, "model_error", None),
        "info": _model_info(app),
    }


# ---------------------------------------------------------------------
# Optional local entrypoint
# ---------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=_env_int("PORT", 8000),
        reload=_env_bool("RELOAD", False),
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
    )
