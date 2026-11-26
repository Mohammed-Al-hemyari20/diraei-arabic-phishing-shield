from __future__ import annotations
import gzip
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.analyzers.text_analyzer import build_arabic_ml_view
from app.engine.pipeline import DiraeiAnalysisPipeline
from app.schemas import AnalyzeRequest


def build_training_pipeline() -> Pipeline:
    vec = FeatureUnion(
        [
            (
                "ar_word",
                TfidfVectorizer(
                    token_pattern=r"[\u0600-\u06FF]{2,}|[a-z]{3,}",
                    ngram_range=(1, 2),
                    min_df=2,
                    max_features=10000,
                    sublinear_tf=True,
                ),
            ),
            (
                "ar_char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=3,
                    max_features=15000,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    clf = LogisticRegression(C=4.0, class_weight="balanced", max_iter=1000, random_state=42)
    return Pipeline([("vec", vec), ("clf", clf)])


def export_portable_json_gz(pipe: Pipeline, output_path: Path, meta: dict) -> None:
    """Export TF-IDF + LogisticRegression weights as pure-Python portable JSON.GZ (zero pickle risk)."""
    word_vec: TfidfVectorizer = pipe.named_steps["vec"].transformer_list[0][1]
    char_vec: TfidfVectorizer = pipe.named_steps["vec"].transformer_list[1][1]
    clf: LogisticRegression = pipe.named_steps["clf"]

    w_names = word_vec.get_feature_names_out()
    c_names = char_vec.get_feature_names_out()
    coefs = clf.coef_[0]
    n_w = len(w_names)

    payload = {
        "version": "v1.3-diraei-portable-logreg-tfidf",
        "project": "Diraei — Arabic Phishing Shield",
        "intercept": float(clf.intercept_[0]),
        "word_idf": {str(w): round(float(v), 6) for w, v in zip(w_names, word_vec.idf_)},
        "word_coef": {str(w): round(float(v), 6) for w, v in zip(w_names, coefs[:n_w])},
        "char_idf": {str(c): round(float(v), 6) for c, v in zip(c_names, char_vec.idf_)},
        "char_coef": {str(c): round(float(v), 6) for c, v in zip(c_names, coefs[n_w:])},
        "meta": meta,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(output_path, "wt", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False)


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, latencies_ms: list[float]) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn),
        "avg_latency_ms": round(float(np.mean(latencies_ms)), 2),
    }


def main(dataset_csv: str, out_portable: str, out_report: str) -> None:
    df = pd.read_csv(dataset_csv)
    tr_df = df[df["split_partition_v10"].isin(["train", "native_train"])].copy().reset_index(drop=True)
    va_df = df[df["split_partition_v10"] == "validation"].copy().reset_index(drop=True)
    te_trans = df[df["split_partition_v10"] == "test"].copy().reset_index(drop=True)
    te_nat = df[df["split_partition_v10"] == "native_test"].copy().reset_index(drop=True)

    X_tr = tr_df["message_text_clean_v08"].apply(build_arabic_ml_view).tolist()
    y_tr = (tr_df["label_final"] == "suspicious").astype(int).values
    g_tr = tr_df["split_group"].values

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    oof_probs = np.zeros(len(y_tr))
    for tr_i, va_i in sgkf.split(X_tr, y_tr, groups=g_tr):
        fold_pipe = build_training_pipeline()
        fold_pipe.fit([X_tr[i] for i in tr_i], y_tr[tr_i])
        oof_probs[va_i] = fold_pipe.predict_proba([X_tr[i] for i in va_i])[:, 1]
    oof_preds = (oof_probs >= 0.5).astype(int)

    final_pipe = build_training_pipeline()
    final_pipe.fit(X_tr, y_tr)

    cv_metrics = {
        "f1": round(float(f1_score(y_tr, oof_preds)), 4),
        "roc_auc": round(float(roc_auc_score(y_tr, oof_probs)), 4),
        "brier": round(float(brier_score_loss(y_tr, oof_probs)), 4),
    }
    trained_breakdown = {
        "translated_email_train": int((tr_df["split_partition_v10"] == "train").sum()),
        "native_arabic_train": int((tr_df["split_partition_v10"] == "native_train").sum()),
    }

    portable_path = Path(out_portable)
    export_portable_json_gz(final_pipe, portable_path, {"trained_breakdown": trained_breakdown, "cv_5fold": cv_metrics})

    prod_pipeline = DiraeiAnalysisPipeline(portable_model_path=portable_path)
    X_va_raw = va_df["message_text_clean_v08"].tolist()
    sk_va_probs = final_pipe.predict_proba([build_arabic_ml_view(t) for t in X_va_raw])[:, 1]
    port_va_probs = np.array([prod_pipeline.ml_classifier.score_text(t) for t in X_va_raw])
    max_diff = float(np.max(np.abs(sk_va_probs - port_va_probs)))

    report = {
        "project": "Diraei — Arabic Phishing Shield",
        "model_version": "v1.3-diraei-portable-logreg-tfidf",
        "portable_vs_sklearn_max_abs_diff": round(max_diff, 6),
        "trained_breakdown": trained_breakdown,
        "cv_5fold_train": cv_metrics,
        "held_out_tracks": {},
    }

    for track_key, sub_df in [
        ("validation_translated_n45", va_df),
        ("track1_translated_test_n48", te_trans),
        ("track2_native_arabic_test_n24", te_nat),
    ]:
        y_true = (sub_df["label_final"] == "suspicious").astype(int).values
        y_pred_hyb, lats = [], []
        level_counts = {"low": 0, "medium": 0, "high": 0, "inconclusive": 0}
        for txt in sub_df["message_text_clean_v08"].tolist():
            t0 = time.perf_counter()
            res = prod_pipeline.analyze(AnalyzeRequest(message_text=txt))
            lats.append((time.perf_counter() - t0) * 1000.0)
            level_counts[res.risk_level.value] += 1
            y_pred_hyb.append(1 if res.risk_level.value in ("medium", "high") else 0)

        ml_probs = final_pipe.predict_proba(sub_df["message_text_clean_v08"].apply(build_arabic_ml_view).tolist())[:, 1]
        ml_preds = (ml_probs >= 0.5).astype(int)

        report["held_out_tracks"][track_key] = {
            "hybrid_production": compute_metrics(y_true, np.array(y_pred_hyb), lats),
            "hybrid_risk_levels": level_counts,
            "ml_only_roc_auc": round(float(roc_auc_score(y_true, ml_probs)), 4),
            "ml_only_f1": round(float(f1_score(y_true, ml_preds, zero_division=0)), 4),
        }

    with open(out_report, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python scripts/train_model.py <dataset_csv> [out_portable] [out_report]")
    csv_arg = sys.argv[1]
    out_p = sys.argv[2] if len(sys.argv) > 2 else str(ROOT / "app" / "models" / "diraei_portable_model_v1.3.json.gz")
    out_r = sys.argv[3] if len(sys.argv) > 3 else str(ROOT / "app" / "models" / "training_evaluation_report_v1.3.json")
    main(csv_arg, out_p, out_r)
