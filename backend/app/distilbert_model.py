from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_MAX_LENGTH = 512
DEFAULT_PHISHING_THRESHOLD = 0.50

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

_model_instance: Optional["DistilBERTModel"] = None


def _dedupe_paths(paths: List[Path]) -> List[Path]:
    out: List[Path] = []
    seen: set[str] = set()
    for p in paths:
        key = str(p.resolve()) if p.exists() else str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _candidate_model_paths() -> List[Path]:

    env_path = os.getenv("DISTILBERT_MODEL_PATH")
    candidates: List[Path] = []

    if env_path:
        candidates.append(Path(env_path).expanduser())

    candidates.extend(
        [
            BASE_DIR.parent / "distliBERT" / "model",
            BASE_DIR.parent / "distilBERT" / "model",
            Path.cwd() / "distliBERT" / "model",
            Path.cwd() / "distilBERT" / "model",
        ]
    )

    return _dedupe_paths([p.resolve() for p in candidates])


def _looks_like_model_dir(path: Path) -> bool:
    if not path.exists() or not path.is_dir():
        return False

    required = (path / "config.json").exists()
    tokenizer_present = any(
        (path / name).exists()
        for name in (
            "tokenizer.json",
            "tokenizer_config.json",
            "vocab.txt",
            "special_tokens_map.json",
        )
    )
    model_present = any(
        (path / name).exists()
        for name in (
            "model.safetensors",
            "pytorch_model.bin",
            "tf_model.h5",
            "flax_model.msgpack",
        )
    )

    return required and (tokenizer_present or model_present)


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
        out = {
            "source": self.source,
            "label": self.label,
            "score": self.score,
            "confidence": self.confidence,
            "raw_probs": self.raw_probs,
            "reasons": self.reasons,
        }
        if self.debug is not None:
            out["debug"] = self.debug
        return out


class DistilBERTModel:
    def __init__(self) -> None:
        self.model_path = self._resolve_model_path()
        if self.model_path is None:
            checked = "\n".join(f"- {p}" for p in _candidate_model_paths())
            raise FileNotFoundError(
                "DistilBERT model path not found.\nChecked paths:\n" + checked
            )

        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.threshold = DEFAULT_PHISHING_THRESHOLD

        logger.info("Loading DistilBERT model from %s", self.model_path)
        logger.info("Using device: %s", self.device)

        # Faster and more memory-friendly loading.
        self.tokenizer = AutoTokenizer.from_pretrained(
            str(self.model_path),
            local_files_only=True,
            use_fast=True,
        )
        self.model = AutoModelForSequenceClassification.from_pretrained(
            str(self.model_path),
            local_files_only=True,
            low_cpu_mem_usage=True,
        )

        self.model.to(self.device)
        self.model.eval()

        self.max_length = self._get_max_length()
        self.id2label = self._get_id2label()
        self.phishing_label_id, self.legit_label_id = self._resolve_label_ids()

        msg = (
            f"[DistilBERT] Model initialized successfully | "
            f"path={self.model_path} | device={self.device} | "
            f"max_length={self.max_length} | labels={self.id2label}"
        )
        logger.info(msg)
        print(msg)

    def _resolve_model_path(self) -> Optional[Path]:
        for candidate in _candidate_model_paths():
            if _looks_like_model_dir(candidate):
                return candidate
        return None

    def _get_max_length(self) -> int:
        candidate = getattr(self.tokenizer, "model_max_length", DEFAULT_MAX_LENGTH)
        if not isinstance(candidate, int) or candidate <= 0 or candidate > 10000:
            candidate = DEFAULT_MAX_LENGTH
        return min(candidate, DEFAULT_MAX_LENGTH)

    def _get_id2label(self) -> Dict[int, str]:
        out: Dict[int, str] = {}

        config_map = getattr(self.model.config, "id2label", {}) or {}
        for key, value in config_map.items():
            try:
                out[int(key)] = str(value).strip().lower()
            except Exception:
                continue

        label2id = getattr(self.model.config, "label2id", {}) or {}
        for label, idx in label2id.items():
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

        if getattr(self.model.config, "num_labels", 2) == 2:
            # Common binary fallback: class 1 = phishing, class 0 = benign.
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

            for key in ("subject", "body", "text", "content", "message"):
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
                if any(lower.startswith(prefix) for prefix in COMMON_HEADERS):
                    continue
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

        # Preserve high-signal entities as placeholders rather than deleting them.
        cleaned = re.sub(
            r"https?://\S+|www\.\S+", " [URL] ", cleaned, flags=re.IGNORECASE
        )
        cleaned = re.sub(r"\b[\w.\-+%]+@[\w.\-]+\.[A-Za-z]{2,}\b", " [EMAIL] ", cleaned)
        cleaned = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", " [IP] ", cleaned)
        cleaned = re.sub(r"\b[a-fA-F0-9:]{2,}\b", " [IPV6] ", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()

        return cleaned

    def _chunk_text(self, text: str) -> List[str]:
        encoding = self.tokenizer(
            text,
            truncation=True,
            max_length=self.max_length,
            stride=min(64, max(0, self.max_length // 4)),
            return_overflowing_tokens=True,
            padding=False,
            return_tensors=None,
        )

        input_ids = encoding.get("input_ids", [])
        if not input_ids:
            return [text]

        chunks: List[str] = []
        for ids in input_ids:
            chunk_text = self.tokenizer.decode(
                ids,
                skip_special_tokens=True,
                clean_up_tokenization_spaces=True,
            ).strip()
            if chunk_text:
                chunks.append(chunk_text)

        return chunks or [text]

    def _phishing_probability_from_logits(self, logits: torch.Tensor) -> float:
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

    def predict(
        self,
        text: Union[str, bytes, Mapping[str, Any], Sequence[Any]],
        include_debug: bool = False,
    ) -> Dict[str, Any]:
        raw_text = self._coerce_text(text)
        if not isinstance(raw_text, str):
            result = self._empty_result("Input could not be converted to text.")
            if include_debug:
                result["debug"] = {"reason": "input_not_convertible"}
            return result

        raw_text = raw_text.strip()
        if not raw_text:
            result = self._empty_result("Empty input.")
            if include_debug:
                result["debug"] = {"reason": "empty_input"}
            return result

        cleaned_text = self._normalize_text(raw_text)
        if not cleaned_text:
            result = self._empty_result("Input became empty after normalization.")
            if include_debug:
                result["debug"] = {"reason": "empty_after_normalization"}
            return result

        chunks = self._chunk_text(cleaned_text)
        phishing_probs: List[float] = []

        for chunk in chunks:
            try:
                phishing_probs.append(self._predict_chunk_probability(chunk))
            except Exception as exc:
                logger.exception("DistilBERT chunk inference failed: %s", exc)

        if not phishing_probs:
            result = self._empty_result("Model inference failed for all chunks.")
            if include_debug:
                result["debug"] = {
                    "reason": "all_chunks_failed",
                    "device": str(self.device),
                    "max_length": self.max_length,
                }
            return result

        # Conservative aggregation: if any chunk looks phishing-like, keep the strongest signal.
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
                "device": str(self.device),
                "chunks": len(phishing_probs),
                "chunk_phishing_probs": [round(p, 4) for p in phishing_probs],
                "final_phishing_prob": round(final_phishing_prob, 4),
                "threshold": self.threshold,
                "max_length": self.max_length,
                "normalized_text": cleaned_text,
                "model_path": str(self.model_path),
                "id2label": self.id2label,
                "phishing_label_id": self.phishing_label_id,
                "legit_label_id": self.legit_label_id,
            }

        return result

    def predict_proba(
        self, text: Union[str, bytes, Mapping[str, Any], Sequence[Any]]
    ) -> float:
        return float(self.predict(text)["score"])


def get_distilbert_model() -> DistilBERTModel:

    global _model_instance
    if _model_instance is None:
        _model_instance = DistilBERTModel()
    return _model_instance


def initialize_distilbert_model(
    verbose: bool = True, warmup: bool = True
) -> Optional[DistilBERTModel]:

    try:
        model = get_distilbert_model()

        if warmup:
            try:
                # Small warm-up to initialize the model path, tokenizer, and inference path.
                model.predict("Warm-up email: please verify your account.")
            except Exception as warm_exc:
                logger.warning("DistilBERT warm-up failed: %s", warm_exc)

        if verbose:
            print(
                f"[DistilBERT] Initialization complete. "
                f"Model is live at: {model.model_path}"
            )

        return model
    except Exception as exc:
        msg = f"[DistilBERT] Initialization failed: {exc}"
        logger.exception(msg)
        if verbose:
            print(msg)
        return None


def predict_phishing(
    text: Union[str, bytes, Mapping[str, Any], Sequence[Any]],
    include_debug: bool = False,
) -> Dict[str, Any]:
    model = get_distilbert_model()
    return model.predict(text, include_debug=include_debug)


model_instance: Optional[DistilBERTModel] = None

__all__ = [
    "DistilBERTModel",
    "DistilBertPrediction",
    "get_distilbert_model",
    "initialize_distilbert_model",
    "predict_phishing",
    "model_instance",
]
