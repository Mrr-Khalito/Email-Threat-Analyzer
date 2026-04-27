from __future__ import annotations

import gc
import logging
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

# Keep tokenizer / BLAS threading conservative for small API workers.
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("JOBLIB_MULTIPROCESSING", "0")

logger = logging.getLogger(__name__)

DEFAULT_MAX_LENGTH = 512
DEFAULT_PHISHING_THRESHOLD = 0.50
DEFAULT_DEVICE = (
    "cuda" if os.getenv("DISTILBERT_DEVICE", "").lower() == "cuda" else "cpu"
)

HF_REPO_ID = os.getenv("DISTILBERT_HF_REPO_ID", "Mrr-Khalito/email-threat-distilbert")
LOCAL_MODEL_PATH = os.getenv("DISTILBERT_MODEL_PATH") or os.getenv(
    "DISTILBERT_LOCAL_MODEL_PATH"
)

# Read token from environment only.
# Set either DISTILBERT_HF_TOKEN or HF_TOKEN in the shell before starting Uvicorn.
HF_TOKEN = os.getenv("DISTILBERT_HF_TOKEN") or os.getenv("HF_TOKEN")

COMMON_HEADERS = (
    "from:",
    "reply-to:",
    "subject:",
    "to:",
    "cc:",
    "bcc:",
    "date:",
    "sent:",
    "received:",
    "mime-version:",
    "content-type:",
    "content-transfer-encoding:",
    "message-id:",
    "return-path:",
    "delivered-to:",
)

SIGNATURE_MARKERS = (
    "--",
    "__",
    "sent from my iphone",
    "sent from my android",
    "best regards",
    "kind regards",
    "regards,",
    "thanks,",
    "thank you,",
)

QUOTE_MARKERS = (
    "on ",
    "wrote:",
    "forwarded message",
    "original message",
)

_torch: Any = None
try:
    import torch as _torch_imported  # type: ignore
except Exception as exc:  # pragma: no cover
    logger.warning("PyTorch unavailable: %s", exc)
else:
    _torch = _torch_imported

torch: Any | None = _torch

if torch is not None:
    try:
        import torch.multiprocessing as _torch_mp  # type: ignore

        # Prefer file-system backed sharing to reduce semaphore pressure.
        _torch_mp.set_sharing_strategy("file_system")
    except Exception:
        pass

AutoModelForSequenceClassification: Any
AutoTokenizer: Any

try:
    from transformers import (  # type: ignore
        AutoModelForSequenceClassification,
        AutoTokenizer,
    )
except Exception as exc:  # pragma: no cover
    AutoModelForSequenceClassification = None
    AutoTokenizer = None
    logger.warning("Transformers unavailable: %s", exc)

_model_instance: Optional["DistilBERTModel"] = None
_model_lock = threading.Lock()


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        value = float(raw)
    except Exception:
        return default
    if value != value:  # NaN guard
        return default
    return value


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return int(float(raw))
    except Exception:
        return default


@dataclass
class DistilBertPrediction:
    source: str
    label: str
    score: float
    confidence: float
    raw_probs: Dict[str, float]
    reasons: List[str]
    debug: Optional[Dict[str, Any]] = None

    def as_dict(self) -> Dict[str, Any]:
        payload = {
            "source": self.source,
            "label": self.label,
            "score": self.score,
            "confidence": self.confidence,
            "raw_probs": self.raw_probs,
            "reasons": self.reasons,
        }
        if self.debug is not None:
            payload["debug"] = self.debug
        return payload


class DistilBERTModel:
    def __init__(self) -> None:
        self.model_source: str = "hf"
        self.model_path: Optional[str] = None
        self.hf_repo_id: str = HF_REPO_ID
        self.hf_token: Optional[str] = HF_TOKEN
        self.local_model_path: Optional[str] = LOCAL_MODEL_PATH
        self.device = self._resolve_device()
        self.threshold = self._resolve_threshold()
        self.max_length_override = self._resolve_max_length_override()
        self.local_model_candidates = self._resolve_local_model_candidates()

        self.tokenizer: Any | None = None
        self.model: Any | None = None
        self.id2label: Dict[int, str] = {}
        self.phishing_label_id: Optional[int] = None
        self.legit_label_id: Optional[int] = None
        self.max_length = DEFAULT_MAX_LENGTH
        self.available = False
        self.load_error: Optional[str] = None

        if (
            torch is None
            or AutoTokenizer is None
            or AutoModelForSequenceClassification is None
        ):
            self.load_error = "Required ML dependencies are unavailable"
            logger.warning(
                "DistilBERT model cannot load because dependencies are missing"
            )
            return

        try:
            self._load_model()
            self.available = True
        except Exception as exc:
            self.load_error = str(exc)
            logger.exception("Failed to initialize DistilBERT model: %s", exc)

    def _resolve_local_model_candidates(self) -> List[Path]:
        candidates: List[Path] = []

        backend_root = Path(__file__).resolve().parents[1]
        default_candidates = [
            backend_root / "distliBERT" / "model",
            backend_root / "distilBERT" / "model",
        ]

        if self.local_model_path:
            provided = Path(self.local_model_path).expanduser()
            if provided.is_absolute():
                candidates.append(provided)
            else:
                # Try both caller working-dir relative and backend-root relative forms.
                candidates.append(Path.cwd() / provided)
                candidates.append(backend_root / provided)

        candidates.extend(default_candidates)

        unique_candidates: List[Path] = []
        seen: set[str] = set()
        for path in candidates:
            try:
                normalized = str(path.resolve())
            except Exception:
                normalized = str(path)
            if normalized in seen:
                continue
            seen.add(normalized)
            unique_candidates.append(Path(normalized))

        return unique_candidates

    def _load_from_pretrained(
        self, pretrained_model_name_or_path: str, *, token: Optional[str] = None
    ) -> None:
        if AutoTokenizer is None:
            raise RuntimeError(
                "AutoTokenizer is unavailable; transformers library failed to import."
            )

        if AutoModelForSequenceClassification is None:
            raise RuntimeError(
                "AutoModelForSequenceClassification is unavailable; transformers library failed to import."
            )

        tokenizer_kwargs: Dict[str, Any] = {
            "pretrained_model_name_or_path": pretrained_model_name_or_path,
            "use_fast": True,
        }
        model_kwargs: Dict[str, Any] = {
            "pretrained_model_name_or_path": pretrained_model_name_or_path,
        }

        if token:
            tokenizer_kwargs["token"] = token
            model_kwargs["token"] = token

        self.tokenizer = AutoTokenizer.from_pretrained(**tokenizer_kwargs)

        try:
            self.model = AutoModelForSequenceClassification.from_pretrained(
                **model_kwargs,
                low_cpu_mem_usage=True,
            )
        except Exception:
            logger.warning(
                "low_cpu_mem_usage load failed for '%s'; retrying standard model load",
                pretrained_model_name_or_path,
                exc_info=True,
            )
            self.model = AutoModelForSequenceClassification.from_pretrained(
                **model_kwargs,
            )

        model = self.model
        assert model is not None
        model.to(self.device)
        model.eval()

        self.max_length = self._get_max_length()
        self.id2label = self._get_id2label()
        self.phishing_label_id, self.legit_label_id = self._resolve_label_ids()

    def _resolve_device(self) -> Any:
        if torch is None:
            return "cpu"
        requested = DEFAULT_DEVICE
        if requested == "cuda" and torch.cuda.is_available():
            return torch.device("cuda")
        return torch.device("cpu")

    def _resolve_threshold(self) -> float:
        value = _env_float("PHISHING_THRESHOLD", DEFAULT_PHISHING_THRESHOLD)
        return max(0.01, min(float(value), 0.99))

    def _resolve_max_length_override(self) -> int:
        value = _env_int("DISTILBERT_MAX_LENGTH", DEFAULT_MAX_LENGTH)
        return max(32, min(int(value), 4096))

    def _load_model(self) -> None:
        logger.info("Using device: %s", self.device)

        hf_error: Optional[Exception] = None
        logger.info(
            "Loading DistilBERT model from Hugging Face repo: %s", self.hf_repo_id
        )
        try:
            self._load_from_pretrained(self.hf_repo_id, token=self.hf_token)
            self.model_source = "hf"
            self.model_path = None
        except Exception as exc:
            hf_error = exc
            logger.warning(
                "Hugging Face DistilBERT load failed; attempting local fallback",
                exc_info=True,
            )

        if self.model is None or self.tokenizer is None:
            local_errors: List[str] = []
            found_local_candidate = False

            for candidate in self.local_model_candidates:
                if not candidate.exists():
                    continue

                found_local_candidate = True
                logger.info("Trying local DistilBERT model path: %s", candidate)
                try:
                    self._load_from_pretrained(str(candidate))
                    self.model_source = "local"
                    self.model_path = str(candidate)
                    logger.info("Loaded local DistilBERT model from: %s", candidate)
                    break
                except Exception as exc:
                    reason = f"{candidate}: {exc}"
                    local_errors.append(reason)
                    logger.warning(
                        "Failed to load local DistilBERT model from '%s'",
                        candidate,
                        exc_info=True,
                    )

            if self.model is None or self.tokenizer is None:
                details: List[str] = []

                if hf_error is not None:
                    details.append(f"Hugging Face load failed: {hf_error}")
                    if not self.hf_token:
                        details.append(
                            "No HF token provided. If repo access is restricted, set DISTILBERT_HF_TOKEN or HF_TOKEN."
                        )

                if local_errors:
                    details.append(
                        "Local fallback attempts failed: " + " | ".join(local_errors)
                    )
                elif not found_local_candidate:
                    details.append(
                        "No local model directory was found for fallback. Set DISTILBERT_MODEL_PATH or DISTILBERT_LOCAL_MODEL_PATH."
                    )

                raise RuntimeError(" ".join(details) or "DistilBERT model load failed.")

        logger.info(
            "DistilBERT ready | source=%s | repo=%s | device=%s | max_length=%s | labels=%s",
            self.model_source,
            self.hf_repo_id,
            self.device,
            self.max_length,
            self.id2label,
        )

    def _get_max_length(self) -> int:
        candidate = getattr(self.tokenizer, "model_max_length", DEFAULT_MAX_LENGTH)
        try:
            candidate_int = int(candidate)
        except Exception:
            candidate_int = DEFAULT_MAX_LENGTH

        if candidate_int <= 0 or candidate_int > 10000:
            candidate_int = DEFAULT_MAX_LENGTH

        return max(32, min(candidate_int, self.max_length_override, DEFAULT_MAX_LENGTH))

    def _get_id2label(self) -> Dict[int, str]:
        out: Dict[int, str] = {}

        config_map = getattr(getattr(self.model, "config", None), "id2label", {}) or {}
        for key, value in getattr(config_map, "items", lambda: [])():
            try:
                out[int(key)] = str(value).strip().lower()
            except Exception:
                continue

        label2id = getattr(getattr(self.model, "config", None), "label2id", {}) or {}
        for label, idx in getattr(label2id, "items", lambda: [])():
            try:
                out.setdefault(int(idx), str(label).strip().lower())
            except Exception:
                continue

        return out

    def _resolve_label_ids(self) -> tuple[Optional[int], Optional[int]]:
        phishing_candidates: List[int] = []
        legit_candidates: List[int] = []

        for idx, name in self.id2label.items():
            if any(
                term in name for term in ("phish", "spam", "malicious", "fraud", "scam")
            ):
                phishing_candidates.append(idx)
            if any(
                term in name
                for term in ("legit", "ham", "benign", "safe", "non-phish", "not_phish")
            ):
                legit_candidates.append(idx)

        if phishing_candidates and legit_candidates:
            return phishing_candidates[0], legit_candidates[0]

        if getattr(getattr(self.model, "config", None), "num_labels", 2) == 2:
            return 1, 0

        return None, None

    def _coerce_text(
        self, text: Union[str, bytes, Mapping[str, Any], Sequence[Any]]
    ) -> str:
        if text is None:
            return ""

        if isinstance(text, bytes):
            return text.decode("utf-8", errors="replace")

        if isinstance(text, str):
            return text

        if isinstance(text, Mapping):
            parts: List[str] = []

            headers = text.get("headers")
            if isinstance(headers, str) and headers.strip():
                parts.append(headers.strip())

            for key in (
                "subject",
                "body",
                "text",
                "content",
                "message",
                "plain_text",
                "html_visible_text",
            ):
                value = text.get(key)
                if isinstance(value, str) and value.strip():
                    parts.append(value.strip())

            if not parts:
                for value in text.values():
                    if isinstance(value, str) and value.strip():
                        parts.append(value.strip())

            return "\n\n".join(parts)

        if isinstance(text, Sequence) and not isinstance(text, (str, bytes, bytearray)):
            parts = [str(item).strip() for item in text if str(item).strip()]
            return "\n\n".join(parts)

        return str(text)

    def _normalize_text(self, text: str) -> str:
        text = text.replace("\r\n", "\n").replace("\r", "\n")

        kept_lines: List[str] = []
        in_headers = True
        in_signature = False
        seen_body_content = False

        for raw_line in text.split("\n"):
            line = raw_line.strip()
            if not line:
                if in_headers:
                    in_headers = False
                continue

            lower = line.lower()

            if in_headers and re.match(r"^[A-Za-z0-9-]+:\s", line):
                continue

            in_headers = False

            if any(
                marker == lower or lower.startswith(marker)
                for marker in SIGNATURE_MARKERS
            ):
                in_signature = True
                continue

            if any(lower.startswith(marker) for marker in QUOTE_MARKERS):
                if seen_body_content:
                    break

            if in_signature:
                continue

            kept_lines.append(line)
            seen_body_content = True

        cleaned = " ".join(kept_lines)

        cleaned = re.sub(
            r"https?://\S+|www\.\S+", " [URL] ", cleaned, flags=re.IGNORECASE
        )
        cleaned = re.sub(r"\b[\w.\-+%]+@[\w.\-]+\.[A-Za-z]{2,}\b", " [EMAIL] ", cleaned)
        cleaned = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", " [IP] ", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()

        return cleaned

    def _chunk_text(self, text: str) -> List[str]:
        if not text:
            return []

        if self.tokenizer is None:
            return [text]

        stride = min(64, max(0, self.max_length // 4))
        try:
            encoding = self.tokenizer(
                text,
                truncation=True,
                max_length=self.max_length,
                stride=stride,
                return_overflowing_tokens=True,
                padding=False,
                return_tensors=None,
            )
        except Exception:
            return [text]

        input_ids = encoding.get("input_ids", []) if isinstance(encoding, dict) else []
        if not input_ids:
            return [text]

        chunks: List[str] = []
        for ids in input_ids:
            try:
                chunk_text = self.tokenizer.decode(
                    ids,
                    skip_special_tokens=True,
                    clean_up_tokenization_spaces=True,
                ).strip()
            except Exception:
                continue
            if chunk_text:
                chunks.append(chunk_text)

        return chunks or [text]

    def _phishing_probability_from_logits(self, logits: Any) -> float:
        if torch is None:
            raise RuntimeError("PyTorch is unavailable")

        if logits.ndim != 2 or logits.shape[0] != 1:
            raise ValueError(f"Unexpected logits shape: {tuple(logits.shape)}")

        num_labels = logits.shape[-1]

        if num_labels == 1:
            return float(torch.sigmoid(logits[0, 0]).item())

        probs = torch.softmax(logits, dim=-1)[0].detach().cpu()

        if self.phishing_label_id is not None and self.phishing_label_id < num_labels:
            return float(probs[self.phishing_label_id].item())

        if num_labels >= 2:
            return float(probs[1].item())

        return float(probs[0].item())

    def _predict_chunk_probability(self, chunk_text: str) -> float:
        if torch is None:
            raise RuntimeError("PyTorch is unavailable")

        if self.tokenizer is None:
            raise RuntimeError("Tokenizer is unavailable")

        if self.model is None:
            raise RuntimeError("Model is unavailable")

        batch = self.tokenizer(
            chunk_text,
            return_tensors="pt",
            truncation=True,
            max_length=self.max_length,
            padding=True,
        )
        batch = {k: v.to(self.device) for k, v in batch.items()}

        with torch.inference_mode():
            outputs = self.model(**batch)

        return self._phishing_probability_from_logits(outputs.logits)

    def _empty_result(self, reason: str) -> Dict[str, Any]:
        return {
            "source": "distilbert",
            "label": "unknown",
            "score": 0.0,
            "confidence": 0.0,
            "raw_probs": {"legit": 0.0, "phishing": 0.0},
            "reasons": [reason],
        }

    def status(self) -> Dict[str, Any]:
        return {
            "available": bool(self.available),
            "model_source": self.model_source,
            "model_path": self.model_path,
            "hf_repo_id": self.hf_repo_id,
            "device": str(self.device),
            "threshold": self.threshold,
            "max_length": self.max_length,
            "load_error": self.load_error,
            "phishing_label_id": self.phishing_label_id,
            "legit_label_id": self.legit_label_id,
        }

    def predict(
        self,
        text: Union[str, bytes, Mapping[str, Any], Sequence[Any]],
        include_debug: bool = False,
    ) -> Dict[str, Any]:
        if not self.available or self.model is None or self.tokenizer is None:
            payload = self._empty_result(
                self.load_error or "DistilBERT model is unavailable."
            )
            if include_debug:
                payload["debug"] = self.status()
            return payload

        raw_text = self._coerce_text(text)
        if not isinstance(raw_text, str):
            payload = self._empty_result("Input could not be converted to text.")
            if include_debug:
                payload["debug"] = self.status()
            return payload

        raw_text = raw_text.strip()
        if not raw_text:
            payload = self._empty_result("Empty input.")
            if include_debug:
                payload["debug"] = self.status()
            return payload

        cleaned_text = self._normalize_text(raw_text)
        if not cleaned_text:
            payload = self._empty_result("Input became empty after normalization.")
            if include_debug:
                payload["debug"] = self.status()
            return payload

        chunks = self._chunk_text(cleaned_text)
        phishing_probs: List[float] = []

        for chunk in chunks:
            try:
                phishing_probs.append(self._predict_chunk_probability(chunk))
            except Exception as exc:
                logger.exception("DistilBERT chunk inference failed: %s", exc)

        if not phishing_probs:
            payload = self._empty_result("Model inference failed for all chunks.")
            if include_debug:
                debug = self.status()
                debug.update(
                    {
                        "reason": "all_chunks_failed",
                        "normalized_text": cleaned_text,
                        "chunk_count": 0,
                    }
                )
                payload["debug"] = debug
            return payload

        final_phishing_prob = max(phishing_probs)
        final_label = "phishing" if final_phishing_prob >= self.threshold else "legit"
        final_confidence = (
            final_phishing_prob
            if final_label == "phishing"
            else (1.0 - final_phishing_prob)
        )

        result: Dict[str, Any] = {
            "source": "distilbert",
            "label": final_label,
            "score": round(final_phishing_prob, 4),
            "confidence": round(final_confidence, 4),
            "raw_probs": {
                "legit": round(1.0 - final_phishing_prob, 4),
                "phishing": round(final_phishing_prob, 4),
            },
            "reasons": [
                f"DistilBERT phishing probability = {final_phishing_prob:.3f}",
                f"Processed {len(phishing_probs)} chunk(s).",
            ],
        }

        if include_debug:
            result["debug"] = {
                **self.status(),
                "chunks": len(phishing_probs),
                "chunk_phishing_probs": [round(p, 4) for p in phishing_probs],
                "final_phishing_prob": round(final_phishing_prob, 4),
                "normalized_text": cleaned_text,
            }

        return result

    def predict_proba(
        self, text: Union[str, bytes, Mapping[str, Any], Sequence[Any]]
    ) -> float:
        return float(self.predict(text)["score"])

    def close(self) -> None:
        try:
            if self.model is not None and torch is not None:
                self.model.to("cpu")
        except Exception:
            pass

        try:
            if (
                torch is not None
                and hasattr(torch, "cuda")
                and torch.cuda.is_available()
            ):
                torch.cuda.empty_cache()
        except Exception:
            pass

        self.model = None
        self.tokenizer = None
        self.available = False
        gc.collect()


def get_distilbert_model() -> DistilBERTModel:
    global _model_instance
    if _model_instance is None:
        with _model_lock:
            if _model_instance is None:
                _model_instance = DistilBERTModel()
    return _model_instance


def initialize_distilbert_model(
    verbose: bool = True, warmup: bool = True
) -> Optional[DistilBERTModel]:
    try:
        model = get_distilbert_model()

        if warmup and model.available:
            try:
                model.predict("Warm-up email: please verify your account.")
            except Exception as warm_exc:
                logger.warning("DistilBERT warm-up failed: %s", warm_exc)

        if verbose:
            if model.available:
                logger.info(
                    "DistilBERT initialization complete via %s (%s)",
                    (
                        "local model"
                        if model.model_source == "local"
                        else "Hugging Face repo"
                    ),
                    model.model_path or model.hf_repo_id,
                )
            else:
                logger.warning(
                    "DistilBERT initialized in unavailable mode: %s", model.load_error
                )

        return model
    except Exception as exc:
        logger.exception("DistilBERT initialization failed: %s", exc)
        if verbose:
            print(f"[DistilBERT] Initialization failed: {exc}")
        return None


def predict_phishing(
    text: Union[str, bytes, Mapping[str, Any], Sequence[Any]],
    include_debug: bool = False,
) -> Dict[str, Any]:
    model = get_distilbert_model()
    return model.predict(text, include_debug=include_debug)


def shutdown_distilbert_model() -> None:
    global _model_instance
    with _model_lock:
        if _model_instance is not None:
            try:
                _model_instance.close()
            finally:
                _model_instance = None
    gc.collect()


model_instance: Optional[DistilBERTModel] = None

__all__ = [
    "COMMON_HEADERS",
    "DistilBERTModel",
    "DistilBertPrediction",
    "get_distilbert_model",
    "initialize_distilbert_model",
    "predict_phishing",
    "shutdown_distilbert_model",
    "model_instance",
]
