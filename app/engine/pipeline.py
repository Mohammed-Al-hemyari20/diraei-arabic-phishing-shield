from __future__ import annotations
import uuid
from pathlib import Path
from typing import Optional

from app.analyzers.text_analyzer import DEFAULT_RULES_PATH, TextAnalyzer, load_rules
from app.analyzers.url_analyzer import LocalUrlAnalyzer
from app.analyzers.url_extractor import extract_urls
from app.engine.evidence import EvidenceAggregator
from app.engine.explanation import ExplanationBuilder
from app.engine.ml_classifier import (
    DEFAULT_JOBLIB_MODEL_PATH,
    DEFAULT_PORTABLE_MODEL_PATH,
    ArabicPhishingMLClassifier,
)
from app.engine.risk_engine import RiskEngine
from app.schemas import AnalyzeRequest, AnalyzeResponse, RISK_LEVEL_AR


class DiraeiAnalysisPipeline:
    """End-to-end modular analysis pipeline for Diraei — Arabic Phishing Shield."""

    def __init__(
        self,
        rules_path: Path = DEFAULT_RULES_PATH,
        portable_model_path: Path = DEFAULT_PORTABLE_MODEL_PATH,
        joblib_model_path: Path = DEFAULT_JOBLIB_MODEL_PATH,
    ):
        rules = load_rules(rules_path)
        self.text_analyzer = TextAnalyzer(rules=rules)
        self.url_analyzer = LocalUrlAnalyzer(rules=rules)
        self.ml_classifier = ArabicPhishingMLClassifier(
            portable_path=portable_model_path,
            joblib_path=joblib_model_path,
        )
        self.aggregator = EvidenceAggregator()
        self.risk_engine = RiskEngine()
        self.explanation_builder = ExplanationBuilder()

    def analyze(self, req: AnalyzeRequest, request_id: Optional[str] = None) -> AnalyzeResponse:
        rid = request_id or str(uuid.uuid4())
        text_inds, text_score, has_benign, text_len = self.text_analyzer.analyze(req.message_text)
        urls = extract_urls(req.message_text, req.url)
        url_reports, url_inds, url_score = self.url_analyzer.analyze_many(urls)
        ml_score = self.ml_classifier.score_text(req.message_text)

        bundle = self.aggregator.aggregate(
            text_indicators=text_inds,
            text_score=text_score,
            has_benign_cue=has_benign,
            text_length=text_len,
            url_reports=url_reports,
            url_indicators=url_inds,
            url_score=url_score,
            ml_score=ml_score,
        )

        risk_level, ml_contributed = self.risk_engine.evaluate(bundle)
        exp = self.explanation_builder.build(risk_level, bundle, ml_contributed)

        return AnalyzeResponse(
            request_id=rid,
            risk_level=risk_level,
            risk_level_ar=RISK_LEVEL_AR[risk_level],
            summary=exp["summary"],
            indicators=exp["indicators"],
            url_analysis=exp["url_analysis"],
            recommendations=exp["recommendations"],
            limitations=exp["limitations"],
        )
