from __future__ import annotations
from typing import Any, Dict, Tuple

from app.schemas import RiskLevel


class RiskEngine:
    """Evidence-grounded risk decision engine aligned with MVP v0.1 & Arch v0.3."""

    def evaluate(self, bundle: Dict[str, Any]) -> Tuple[RiskLevel, bool]:
        """Returns (RiskLevel, ml_contributed_flag)."""
        r_score = bundle["total_rule_score"]
        pos_score = bundle["positive_score"]
        pos_cnt = bundle["positive_count"]
        has_high_pos = bundle["has_high_severity_pos"]
        has_benign = bundle["has_benign_cue"]
        tlen = bundle["text_length"]
        ml_prob = bundle["ml_score_internal"]
        has_urls = bundle["has_urls"]
        has_unparseable = bundle["has_unparseable_url"]

        # Case 1: URL-only submission (no message text)
        if tlen == 0 and has_urls:
            if has_unparseable and r_score == 0:
                return RiskLevel.inconclusive, False
            if r_score >= 5 or (r_score >= 4 and pos_cnt >= 2):
                return RiskLevel.high, False
            if r_score >= 3:
                return RiskLevel.medium, False
            if r_score >= 1:
                return RiskLevel.inconclusive, False
            return RiskLevel.low, False

        # Case 2: Very short text with no meaningful indicators -> inconclusive (UC-05)
        if tlen < 20 and pos_cnt == 0:
            return RiskLevel.inconclusive, False

        # Case 3: Protective benign context suppresses false alarms ONLY if no high-severity phishing conflict exists
        if has_benign and r_score <= 1 and not has_high_pos and pos_score < 3:
            return RiskLevel.low, False

        # Case 4: Hybrid fusion (Rules + Local URL + Arabic ML Model)
        if ml_prob is not None:
            is_short = tlen < 150

            if r_score >= 5 or (r_score >= 3 and ml_prob >= 0.45) or (r_score >= 2 and ml_prob >= 0.65):
                return RiskLevel.high, (ml_prob >= 0.50)

            if (
                r_score >= 3
                or (not is_short and ml_prob >= 0.58 and not has_benign)
                or (is_short and r_score >= 2 and ml_prob >= 0.55)
                or (is_short and ml_prob >= 0.80 and not has_benign)
            ):
                return RiskLevel.medium, (r_score < 3 or ml_prob >= 0.55)

            if (
                (is_short and r_score <= 1 and ml_prob >= 0.48)
                or (r_score == 2 and ml_prob < 0.55)
                or (0.45 <= ml_prob < 0.58 and pos_cnt == 0)
            ):
                return RiskLevel.inconclusive, False

            return RiskLevel.low, False

        # Fallback (English-only messages or rules-only mode)
        if r_score >= 5 or (pos_cnt >= 2 and r_score >= 4):
            return RiskLevel.high, False
        if r_score >= 3:
            return RiskLevel.medium, False
        if r_score == 2 and not has_benign:
            return RiskLevel.inconclusive, False
        return RiskLevel.low, False
