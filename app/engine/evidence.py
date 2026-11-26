from __future__ import annotations
from typing import Any, Dict, List, Optional


class EvidenceAggregator:
    """Unifies text indicators, local URL indicators, and optional ML semantic cue."""

    def aggregate(
        self,
        text_indicators: List[Dict[str, Any]],
        text_score: int,
        has_benign_cue: bool,
        text_length: int,
        url_reports: List[Dict[str, Any]],
        url_indicators: List[Dict[str, Any]],
        url_score: int,
        ml_score: Optional[float],
    ) -> Dict[str, Any]:
        combined_indicators = list(text_indicators) + list(url_indicators)
        pos_indicators = [ind for ind in combined_indicators if int(ind.get("weight", 0)) > 0]
        positive_score = sum(int(ind.get("weight", 0)) for ind in pos_indicators)
        has_high_severity_pos = any(ind.get("severity") == "high" and int(ind.get("weight", 0)) > 0 for ind in pos_indicators)
        total_rule_score = int(text_score) + int(url_score)
        has_unparseable_url = any(not r.get("parse_valid", True) for r in url_reports)

        return {
            "indicators": combined_indicators,
            "positive_indicators": pos_indicators,
            "positive_count": len(pos_indicators),
            "positive_score": positive_score,
            "has_high_severity_pos": has_high_severity_pos,
            "text_score": int(text_score),
            "url_score": int(url_score),
            "total_rule_score": total_rule_score,
            "has_benign_cue": has_benign_cue,
            "text_length": text_length,
            "url_reports": url_reports,
            "has_urls": len(url_reports) > 0,
            "has_unparseable_url": has_unparseable_url,
            "ml_score_internal": ml_score,
        }
