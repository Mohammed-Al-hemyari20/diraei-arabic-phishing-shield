# Diraei — Arabic Phishing Shield (درعي — درع التصيد العربي)

An explainable Arabic & English phishing and social-engineering detection backend (**FastAPI + Offline Lexical URL Analyzer + Zero-Pickle Portable ML Model**) built for **SHIRAA 2026 Hackathon**.

## Highlights (v1.3 — Team Handoff Ready)
- **Official Brand Identity:** Unified under **Diraei — Arabic Phishing Shield (`درعي — درع التصيد العربي`)** across API responses, model metadata, docs, and frontend helpers.
- **Zero-Pickle Portable ML (`app/models/diraei_portable_model_v1.3.json.gz`):** Pure-Python TF-IDF + Logistic Regression inference (`0.0` max diff vs scikit-learn) with no `scikit-learn`/`numpy` runtime dependency.
- **Clean Swagger UI & Production Toggle (`DIRAEI_ENABLE_DOCS`):** Self-contained OpenAPI schema (zero `$defs` errors) enabled locally for team integration, and hidden cleanly (`404`) in public production by setting `DIRAEI_ENABLE_DOCS=false`.
- **Strictly Offline URL Inspection:** Uses `urllib.parse` only — **zero HTTP/DNS calls**, defanged non-clickable URLs (`hxxp://...[.]...`).
- **Privacy & Security by Design:** No default message storage, no message content in server logs, strict length caps (`10,000` chars text / `2,048` chars URL -> `413`), and rate limiting (`30 req/min -> 429`).

## Verified Benchmarks (Zero-Leakage Group Splits)
- **5-Fold Stratified Group CV (Train, `n=225`):** `F1 = 0.8962`, `ROC-AUC = 0.9758`
- **Track 1 — Translated Email Test (`n=48`, 50/50):** Hybrid `Precision = 1.000`, `Recall = 0.833`, `F1 = 0.909`, `FPR = 0.000` (`Avg Latency ~ 5 ms`).
- **Track 2 — Native Arabic Core Test (`n=24`, incl. 6 Hard Negatives):** Hybrid `Precision = 1.000`, `Recall = 1.000`, `F1 = 1.000`, `FPR = 0.000` (`Avg Latency ~ 2 ms`).
- **Track 3 — Regional PDF Samples (`n=12`, out-of-sample):** `8/8` suspicious caught (`high`) and `4/4` ambiguous preserved (`inconclusive`).

## Quick Start (VS Code)
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pytest -v
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- Local Swagger UI (team testing): `http://127.0.0.1:8000/docs`
- Health check: `http://127.0.0.1:8000/api/v1/health`
- Frontend integration helper: `frontend/api_client_example.js`
- Public deployment (hide `/docs`): set `DIRAEI_ENABLE_DOCS=false` and `DIRAEI_CORS_ORIGINS=https://your-site`

---

## درعي — درع التصيد العربي (الإصدار 1.3 — جاهز لتسليم الفريق)

نظام ذكي وقابل للتفسير لتحليل رسائل التصيد الاحتيالي والهندسة الاجتماعية بالعربية والإنجليزية والمحتوى المختلط (مع أو بدون رابط)، مبني بـ **FastAPI** وفق معمارية `v0.3` لمشروع **درعي** ضمن هاكاثون **شراع 2026**.

### خطوات التشغيل والربط مع فريق الويب
1. افتح مجلد `diraei-arabic-phishing-shield` في VS Code وأنشئ وفعّل البيئة الافتراضية `.venv`.
2. ثبّت المتطلبات الخفيفة: `pip install -r requirements.txt`
3. شغّل الاختبارات الآلية (`25` اختباراً): `pytest -v`
4. شغّل الخادم: `uvicorn app.main:app --reload --host 127.0.0.1 --port 8000`
5. استخدم ملف `frontend/api_client_example.js` لربط واجهة الويب العربية بنقطة `POST /api/v1/analyze` بأمان (`textContent` لمنع XSS).
6. عند النشر العام للجمهور، أضف متغير البيئة `DIRAEI_ENABLE_DOCS=false` لإخفاء `/docs` و`/redoc` و`/openapi.json` تلقائياً (`404`).

### التصريح بالمصادر والأدوات المفتوحة (SHIRAA 2026 Compliance)
- **المكتبات المفتوحة:** Python 3, FastAPI, Pydantic, Uvicorn, pytest (و`scikit-learn` / `pandas` / `numpy` لمرحلة التدريب فقط).
- **حوكمة البيانات:** ملفات البيانات البحثية الخام مستبعدة بالكامل عبر `.gitignore` ولا يُعاد توزيعها علناً.
