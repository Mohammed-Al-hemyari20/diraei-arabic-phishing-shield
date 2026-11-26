from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "data" / "rules.json"

DIACRITICS_RE = re.compile(r"[\u064B-\u065F\u0670]")
ARABIC_TRANS = str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي", "ة": "ه"})
SECURITY_KEYWORDS_RE = re.compile(
    r"\b(?:otp|pin|cvv|kyc|paypal|dhl|fedex|microsoft|outlook|office365|google|visa|stripe|netflix|telegram|docusign|bank)\b",
    re.I,
)
URL_REPLACE_RE = re.compile(r'https?://[^\s<>"]+|www\.[^\s<>"]+', re.I)


def load_rules(rules_path: Path = DEFAULT_RULES_PATH) -> Dict[str, Any]:
    with open(rules_path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def normalize_arabic_conservative(text: str) -> str:
    """Conservative Arabic normalization preserving digits, URLs, and punctuation."""
    t = DIACRITICS_RE.sub("", str(text or "")).replace("ـ", "")
    t = t.translate(ARABIC_TRANS)
    return re.sub(r"\s+", " ", t).strip()


def clean_text_for_ml(text: str) -> str:
    """Anti-shortcut cleaning pipeline identical across training and inference."""
    if not isinstance(text, str):
        return ""
    t = text
    t = re.sub(r"/\*.*?\*/", " ", t, flags=re.S)
    t = re.sub(r"[.#@]?[A-Za-z0-9_\-\s,]+\{[^\}]{5,}\}", " ", t)
    t = re.sub(r"=\s*(?:20|A0|2C|3D|E2|80|99|98|9C|9D|93|94|C2|D8|D9|09|0A|0D)\b", " ", t, flags=re.I)
    t = re.sub(r"(?m)=\s*$", " ", t)
    t = re.sub(r"\s=\s", " ", t)
    t = re.sub(r"<\s*mailto\s*:[^>]*>", " ", t, flags=re.I)
    t = re.sub(r"user\s*@\s*domain", " ", t, flags=re.I)
    t = re.sub(r"<\s*x-\s*متدفق\s*>", " ", t, flags=re.I)
    t = re.sub(r"<{1,2}\s*(?:link|رابط)\s*>{1,2}", " ", t, flags=re.I)
    t = re.sub(r"<\s*tel\s*:[^>]*>", " ", t, flags=re.I)
    t = re.sub(r"<\s*الهاتف\s*:[^>]*>", " ", t, flags=re.I)
    t = re.sub(r"\[[A-Z_]+\]", " ", t)
    t = URL_REPLACE_RE.sub(" رابط_خارجي ", t)
    t = normalize_arabic_conservative(t)
    return t


def build_arabic_ml_view(text: str) -> str:
    """Arabic-focused feature view preventing English newsletter boilerplate bias."""
    cleaned_low = clean_text_for_ml(text).lower()
    sec_kw = SECURITY_KEYWORDS_RE.findall(cleaned_low)
    ar_only = re.sub(r"[^\u0600-\u06FF\s]", " ", cleaned_low)
    return re.sub(r"\s+", " ", f"{ar_only} {' '.join(sec_kw)}").strip()


def redact_evidence_snippet(snippet: str) -> str:
    """Avoid echoing sensitive digit strings (OTP/card/phone) back in evidence excerpts."""
    s = re.sub(r"\b\d{4,}\b", "[رقم]", str(snippet or ""))
    return s[:90].strip()


class TextAnalyzer:
    def __init__(self, rules: Dict[str, Any] | None = None):
        self.rules = rules if rules is not None else load_rules()
        self.text_rules = self.rules.get("text_rules", [])

    def analyze(self, raw_text: str | None) -> Tuple[List[Dict[str, Any]], int, bool, int]:
        if not raw_text:
            return [], 0, False, 0

        norm_t = normalize_arabic_conservative(raw_text)
        findings: List[Dict[str, Any]] = []
        total_weight = 0
        has_benign_cue = False

        for rule in self.text_rules:
            guards = rule.get("negative_guards", [])
            if any(re.search(g, norm_t, re.I) for g in guards):
                continue

            matched_ev = None
            for pat in rule.get("patterns", []):
                m = re.search(pat, norm_t, re.I)
                if m:
                    matched_ev = m.group(0)
                    break

            if matched_ev:
                weight = int(rule.get("weight", 1))
                findings.append(
                    {
                        "category": rule["category"],
                        "indicator": rule["indicator"],
                        "evidence": redact_evidence_snippet(matched_ev),
                        "source": "text",
                        "severity": rule["severity"],
                        "weight": weight,
                        "description": rule["description_ar"],
                    }
                )
                total_weight += weight
                if rule["category"] == "benign_context":
                    has_benign_cue = True

        return findings, total_weight, has_benign_cue, len(norm_t)
