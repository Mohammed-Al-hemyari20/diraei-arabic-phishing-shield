# Data Card — Diraei: Arabic Phishing Shield (`درعي — درع التصيد العربي`)

**Version:** 1.3  
**Hackathon:** SHIRAA 2026 Hackathon  
**Last Updated:** 2026-11-23  
**Public Open Subset License:** Creative Commons Attribution 4.0 International (`CC-BY-4.0`)

---

## 1. Executive Summary
This Data Card documents the datasets, governance policy, privacy sanitization steps, zero-leakage splitting methodology, and multi-track evaluation protocol used to develop and validate **Diraei — Arabic Phishing Shield (`درعي — درع التصيد العربي`)**.

To uphold strict intellectual property and privacy compliance, training and evaluation data are governed under a **two-tier policy**:
- **Tier A — Open Public Release (`CC-BY-4.0`):** `60` team-authored native Arabic & mixed Arabic/English messages (`diraei_native_arabic_core_cc_by_4.csv`), including `15` Hard Negatives, containing zero PII and using RFC 5737 documentation IPs (`198.51.100.x`, `203.0.113.x`) for synthetic IP-URL cases.
- **Tier B — Internal Development Only (Not Redistributed Publicly):** `322` research email records used internally for model training and zero-leakage validation/testing after full PII redaction and deduplication. Raw Tier B texts are excluded from this repository via `.gitignore`; only the learned statistical weights (`app/models/diraei_portable_model_v1.3.json.gz`), explainable rules (`app/data/rules.json`), training script (`scripts/train_model.py`), and evaluation metrics (`app/models/training_evaluation_report_v1.3.json`) are published.

---

## 2. Dataset Composition & Governance Tiers

| Governance Tier | Source / Subset | Total Rows | Benign | Suspicious | Inconclusive | Origin | Publicly Released? |
|---|---|---:|---:|---:|---:|---|---|
| **Tier A (`CC-BY-4.0`)** | `diraei_native_arabic_core_cc_by_4.csv` (Team-Authored Native Core) | **60** | 30 *(incl. 15 Hard Negatives)* | 30 | 0 | Synthetic, team-authored (`51` ar, `9` ar-en) | **Yes (Included in repo)** |
| **Tier B (Internal Dev Only)** | Bilingual Legitimate Emails (`legit-bilingual.csv`) | **150** | 139 | 0 | 11 | Translated research corpus | **No (Excluded via `.gitignore`)** |
| **Tier B (Internal Dev Only)** | Bilingual Phishing Emails (`phishing-bilingual.csv`) | **150** | 4 | 118 | 28 | Translated research corpus | **No (Excluded via `.gitignore`)** |
| **Tier B (Internal Dev Only)** | Supplemental Phishing Sample (`phish_sample.xlsx`) | **22** | 10 | 11 | 1 | Research sample (`origin_unverified`) | **No (Excluded via `.gitignore`)** |
| **Master Total (Dev + Eval)** | **Combined Pre-Training Corpus** | **382** | **183** | **159** | **40** | Mixed (reported separately per track) | Tier A Only |
| **Out-of-Sample Benchmark** | Regional User-Reported Cases (PDF Track 3) | **12** | 0 | 8 | 4 | Out-of-sample regional messages (never used in training) | **No (Privacy-protected; metrics reported)** |

---

## 3. Zero-Leakage Partitioning Strategy
All binary email records (`n=282`) were grouped by similarity/duplicate clusters (`split_group`) and partitioned using **6-Fold `StratifiedGroupKFold`** to guarantee **zero group overlap** between training, validation, and testing. The `60` Tier A native Arabic samples were independently split (`36` train / `24` test) with **zero exact text overlap**, and the `40` inconclusive email records were isolated in a dedicated holdout partition.

| Split Partition | Benign | Suspicious | Inconclusive | Total | Purpose |
|---|---:|---:|---:|---:|---|
| `train` (Tier B Emails) | 104 | 85 | 0 | **189** | Model training + 5-Fold Group CV |
| `native_train` (Tier A Core) | 18 *(9 normal + 9 hard neg)* | 18 | 0 | **36** | Native Arabic & Hard Negative training |
| `validation` (Tier B Emails) | 25 | 20 | 0 | **45** | Hyperparameter tuning & rule refinement |
| `test` (Track 1 — Tier B Emails) | 24 | 24 | 0 | **48** | Balanced (50/50) held-out evaluation |
| `native_test` (Track 2 — Tier A Core) | 12 *(6 normal + 6 hard neg)* | 12 | 0 | **24** | Held-out native Arabic & Hard Negative evaluation |
| `holdout_inconclusive` (Tier B) | 0 | 0 | 40 | **40** | Ambiguous/incomplete samples excluded from binary training |

---

## 4. Privacy, Sanitization & Anti-Shortcut Controls
1. **PII Auditing & Redaction:**
   - **Tier A (`60` rows):** `60/60` verified `CLEAN_AUTHORED_NO_PII` (`0` real emails, `0` real phone numbers, `0` real individuals; synthetic IP examples use RFC 5737 documentation blocks).
   - **Tier B (`322` rows):** `90` rows redacted and verified (`REDACTED_AND_VERIFIED_V08`) and `232` rows cleared (`CLEARED_V08_DEV`) prior to internal training.
2. **Elimination of Shortcut Artifacts (`v1.0` -> `v1.3`):**
   - Export and redaction artifacts that previously correlated with labels (`[PHONE]`, `[EMAIL]`, `user @ domain`, `<link>`, Quoted-Printable `=20/=3D`, stray `=`, and raw CSS blocks) were reduced to **`0` occurrences** in the ML feature pipeline (`clean_text_for_ml`).
   - English newsletter boilerplate bias was mitigated by restricting ML features (`build_arabic_ml_view`) to Arabic word/character n-grams plus explicit security keywords (`otp`, `pin`, `cvv`, `kyc`, etc.).
3. **Runtime Privacy:** Diraei stores **zero user messages or URLs by default**, logs metadata only (`request_id`, status, `risk_level`, counts), and performs **zero outbound HTTP/DNS requests**.

---

## 5. Multi-Track Evaluation Summary (`v1.3`)
Metrics are strictly reported **per track** (never conflating translated and native synthetic performance):
- **5-Fold Stratified Group CV (`train + native_train`, `n=225`):** `F1 = 0.8962`, `ROC-AUC = 0.9758`, `Brier = 0.0875`.
- **Track 1 — Translated Email Test (`n=48`, 50/50 balanced):** Hybrid `Precision = 1.000`, `Recall = 0.8333`, `F1 = 0.9091`, `FPR = 0.000`, `Avg Latency = 4.26 ms` (vs Rules-Only baseline `F1 = 0.345`).
- **Track 2 — Native Arabic Core Test (`n=24`, incl. 6 Hard Negatives):** Hybrid `Precision = 1.000`, `Recall = 1.000`, `F1 = 1.000`, `FPR = 0.000`, `Avg Latency = 1.25 ms`.
- **Track 3 — Out-of-Sample Regional PDFs (`n=12`):** `8/8` confirmed phishing caught (`high`), `4/4` ambiguous messages preserved as `inconclusive`.
- **Model Portability Verification:** Pure-Python portable model (`diraei_portable_model_v1.3.json.gz`) matches `scikit-learn` probabilities with **`0.0` maximum absolute difference**.

---

## 6. Open-Source Disclosure & Intended Use
- **Open-Source Software Used:** Python 3, FastAPI, Pydantic, Uvicorn, pytest, httpx (runtime & testing); scikit-learn, pandas, numpy (offline training only).
- **Intended Use:** Preliminary awareness and decision-support tool to help Arabic-speaking users recognize phishing and social-engineering cues.
- **Limitations:** Not a guaranteed verdict of safety or fraud; lexical URL inspection does not visit web pages or query live threat-intelligence feeds; dataset size (`n=382`) is scoped for an MVP and should be expanded with verified regional corpora in future iterations.

---
---

# بطاقة البيانات والمصادر — درعي: درع التصيد العربي (`Diraei — Arabic Phishing Shield`)

**الإصدار:** `1.3`  
**الفعالية:** هاكاثون شراع 2026 (`SHIRAA 2026`)  
**ترخيص النواة العربية المفتوحة:** المشاع الإبداعي `CC-BY-4.0`

## 1. ملخص الحوكمة والملكية الفكرية
تُوثّق هذه البطاقة مصادر البيانات، وسياسة الخصوصية والتراخيص، وآلية التقسيم المقاوم للتسرب، ونتائج التقييم المعتمدة في مشروع **درعي — درع التصيد العربي**. وللالتزام الصارم بحقوق الملكية الفكرية وحماية الخصوصية، فُصلت البيانات إلى مستويين:
- **المستوى المفتوح (`Tier A — CC-BY-4.0`):** `60` عينة عربية أصيلة ومختلطة من تأليف الفريق (`diraei_native_arabic_core_cc_by_4.csv`) تشمل `15` حالة سلبية صعبة (`Hard Negatives`)، خالية تماماً من أي بيانات شخصية (`0` PII)، وتستخدم عناوين IP مخصصة للتوثيق فقط (`RFC 5737`) في الأمثلة التركيبية. هذا الملف مرفق بالكامل ومفتوح للمراجعة.
- **المستوى التطويري الداخلي (`Tier B — Internal Dev Only`):** `322` عينة بريد من مصادر بحثية خضعت للتنقيح من البيانات الشخصية (`90` عينة منقّحة ومفحوصة + `232` سليمة) واستُخدمت للتدريب والتقييم الداخلي فقط دون إعادة توزيع نصوصها الخام علناً. جميع ملفات `Tier B` مستبعدة تلقائياً عبر `.gitignore`، بينما نُشرت الأوزان الرياضية المحمولة فقط (`diraei_portable_model_v1.3.json.gz`) وملف القواعد (`rules.json`) وسكريبت التدريب (`scripts/train_model.py`) وتقرير التقييم (`training_evaluation_report_v1.3.json`).

## 2. ملخص التقسيم الخالي من التسرب (`Zero-Leakage Splits`)
- **التدريب (`225` عينة):** `189` بريداً منظّفاً (`104` سليم / `85` مشبوه) + `36` نواة عربية أصيلة (`18` سليم منها `9` حالات سلبية صعبة / `18` مشبوه).
- **التحقق (`Validation` — `45` عينة):** `25` سليماً / `20` مشبوهاً لضبط العتبات والقواعد.
- **الاختبار المستقل — المسار 1 (`Test` — `48` عينة مترجمة متوازنة 50/50):** `24` سليماً / `24` مشبوهاً (دون أي تداخل مجموعات مع التدريب).
- **الاختبار المستقل — المسار 2 (`Native Test` — `24` عينة عربية أصيلة):** `12` سليماً (بينها `6` حالات سلبية صعبة) / `12` مشبوهاً (`0` تداخل نصي).
- **العزل (`Holdout Inconclusive` — `40` عينة):** رسائل ملتبسة أو ناقصة استُبعدت من التدريب الثنائي.
- **المسار 3 (اختبار خارجي — `12` عينة إقليمية مبلّغ عنها):** لم تدخل التدريب مطلقاً؛ التقط المحرك **`8/8`** تصيد مؤكد (`مرتفع`) وحفظ **`4/4`** حالات ملتبسة كـ **`غير حاسم`**.

## 3. ضوابط مكافحة الشوائب والخصوصية
- أُزيلت شوائب التصدير والتنقيح التي قد تضلل النموذج (`[PHONE]`، `[EMAIL]`، `user @ domain`، `<link>`، وترميز `Quoted-Printable` وكتل `CSS`) لتصل إلى **`0`** في خط معالجة النموذج.
- لا يحتفظ النظام بأي رسالة أو رابط يُدخله المستخدم، ولا يسجّل النصوص في سجلات الخادم، ولا يُجري أي اتصال HTTP أو DNS بالروابط المفحوصة.

## 4. التصريح بالأدوات المفتوحة وحدود الاستخدام
- **المكتبات المفتوحة:** Python 3، FastAPI، Pydantic، Uvicorn، pytest، httpx (للتشغيل والاختبار)، وscikit-learn، pandas، numpy (للتدريب دون اتصال فقط).
- **الغرض والحدود:** أداة مساعدة مبدئية للتوعية وتقليل مخاطر التصيد، وليست ضماناً قاطعاً للسلامة؛ الفحص شكلي ومحلي دون زيارة الروابط، وحجم البيانات الحالي مخصص لنسخة أولية (`MVP`) قابلة للتوسع مستقبلاً.
