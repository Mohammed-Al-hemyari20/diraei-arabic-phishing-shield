from __future__ import annotations
import gzip
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Dict, Optional

from app.analyzers.text_analyzer import build_arabic_ml_view

DEFAULT_PORTABLE_MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "diraei_portable_model_v1.3.json.gz"
DEFAULT_JOBLIB_MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "diraei_model_v1.3.joblib"

WORD_TOKEN_RE = re.compile(r"[\u0600-\u06FF]{2,}|[a-z]{3,}")
CHAR_WORD_RE = re.compile(r"\S+")


def _extract_word_ngrams(text: str) -> Counter:
    tokens = WORD_TOKEN_RE.findall(text)
    counts = Counter(tokens)
    for i in range(len(tokens) - 1):
        counts[f"{tokens[i]} {tokens[i + 1]}"] += 1
    return counts


def _extract_char_wb_ngrams(text: str, min_n: int = 3, max_n: int = 5) -> Counter:
    counts: Counter = Counter()
    for word in CHAR_WORD_RE.findall(text):
        padded = f" {word} "
        plen = len(padded)
        for n in range(min_n, max_n + 1):
            if plen >= n:
                for i in range(plen - n + 1):
                    counts[padded[i : i + n]] += 1
    return counts


def _tfidf_dot(counts: Counter, vocab_idf: Dict[str, float], vocab_coef: Dict[str, float]) -> float:
    weighted = {}
    norm_sq = 0.0
    for feat, tf in counts.items():
        idf = vocab_idf.get(feat)
        if idf is not None:
            val = (1.0 + math.log(tf)) * idf
            weighted[feat] = val
            norm_sq += val * val
    if norm_sq <= 0.0:
        return 0.0
    inv_norm = 1.0 / math.sqrt(norm_sq)
    return sum((val * inv_norm) * vocab_coef[feat] for feat, val in weighted.items())


class ArabicPhishingMLClassifier:
    """Version-independent ML scoring layer for Diraei (never exposed as raw percentage).

    Uses pure-Python portable JSON.GZ weights by default so deployment never breaks across
    Python 3.10–3.13, Windows/Linux, NumPy 1.x/2.x, or scikit-learn versions.
    """

    def __init__(
        self,
        portable_path: Path = DEFAULT_PORTABLE_MODEL_PATH,
        joblib_path: Path = DEFAULT_JOBLIB_MODEL_PATH,
    ):
        self.portable_path = portable_path
        self.joblib_path = joblib_path
        self.portable_model = None
        self.sklearn_pipeline = None
        self.version = "rules-only-fallback"

        if portable_path.exists():
            with gzip.open(portable_path, "rt", encoding="utf-8") as fh:
                self.portable_model = json.load(fh)
            self.version = self.portable_model.get("version", "v1.3-diraei-portable")
        elif joblib_path.exists():
            try:
                import joblib
                bundle = joblib.load(joblib_path)
                self.sklearn_pipeline = bundle["pipeline"]
                self.version = bundle.get("version", "v1.3-diraei-joblib")
            except Exception:
                self.sklearn_pipeline = None
                self.version = "rules-only-fallback"

    @property
    def is_loaded(self) -> bool:
        return self.portable_model is not None or self.sklearn_pipeline is not None

    def score_text(self, raw_text: Optional[str]) -> Optional[float]:
        if not self.is_loaded or not raw_text:
            return None
        view = build_arabic_ml_view(raw_text)
        if len(view) < 12:
            return None

        if self.portable_model is not None:
            w_counts = _extract_word_ngrams(view)
            c_counts = _extract_char_wb_ngrams(view, 3, 5)
            logit = float(self.portable_model["intercept"])
            logit += _tfidf_dot(w_counts, self.portable_model["word_idf"], self.portable_model["word_coef"])
            logit += _tfidf_dot(c_counts, self.portable_model["char_idf"], self.portable_model["char_coef"])
            logit = max(-30.0, min(30.0, logit))
            return 1.0 / (1.0 + math.exp(-logit))

        return float(self.sklearn_pipeline.predict_proba([view])[0, 1])
