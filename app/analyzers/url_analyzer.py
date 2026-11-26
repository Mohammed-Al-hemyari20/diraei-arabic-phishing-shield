from __future__ import annotations
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from app.analyzers.text_analyzer import load_rules
from app.analyzers.url_extractor import defang_url

IP_HOST_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
VALID_HOST_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$", re.I)


class LocalUrlAnalyzer:
    """Strictly offline lexical URL analyzer using urllib.parse only (zero HTTP/DNS calls)."""

    def __init__(self, rules: Dict[str, Any] | None = None):
        cfg = rules if rules is not None else load_rules()
        self.url_rules = cfg.get("url_rules", {})
        self.shorteners = self.url_rules.get("shorteners", [])
        self.suspicious_tlds = self.url_rules.get("suspicious_tlds", [])
        self.messaging_domains = self.url_rules.get("messaging_redirect_domains", [])
        self.brand_keywords = self.url_rules.get("brand_keywords", [])

    def analyze_one(self, raw_url: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]], int]:
        u = raw_url.strip()
        candidate = u if re.match(r"^https?://", u, re.I) else f"http://{u}"
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()

        signals_text: List[str] = []
        notes: List[str] = ["تم تحليل الرابط نصيًا ومحليًا فقط دون فتحه أو إرسال أي طلب شبكة."]
        indicator_items: List[Dict[str, Any]] = []
        url_score = 0

        if not host or (not IP_HOST_RE.match(host) and not VALID_HOST_RE.match(host)):
            notes.append("تنسيق الرابط غير مكتمل أو غير واضح؛ تعذر فحص جميع خصائصه بدقة.")
            return (
                {
                    "url_defanged": defang_url(raw_url),
                    "domain": host or "غير محدد",
                    "was_visited": False,
                    "parse_valid": False,
                    "signals": ["unparseable_url"],
                    "notes": notes,
                },
                [],
                0,
            )

        def add_sig(code: str, severity: str, weight: int, desc_ar: str) -> None:
            nonlocal url_score
            signals_text.append(code)
            url_score += weight
            indicator_items.append(
                {
                    "category": "url_signal",
                    "indicator": code,
                    "evidence": host.replace(".", "[.]"),
                    "source": "url",
                    "severity": severity,
                    "weight": weight,
                    "description": desc_ar,
                }
            )

        if IP_HOST_RE.match(host):
            add_sig("ip_literal_host", "high", 3, "استخدام عنوان IP رقمي مباشر بدل اسم نطاق رسمي.")

        if any(host == s or host.endswith("." + s) for s in self.shorteners):
            add_sig("shortened_url", "medium", 1, "رابط مختصر يُخفي الوجهة الفعلية (مؤشر مساعد لا يكفي وحده).")

        if any(host.endswith(tld) for tld in self.suspicious_tlds):
            add_sig("uncommon_or_risky_tld", "medium", 2, "امتداد النطاق غير معتاد للجهات الرسمية والمصارف.")

        if any(host == d or host.endswith("." + d) for d in self.messaging_domains):
            add_sig("off_platform_messaging_link", "medium", 2, "رابط يحوّل مباشرة إلى محادثة خارجية (واتساب/تيليجرام).")

        if host.count(".") >= 3 and not IP_HOST_RE.match(host):
            add_sig("many_subdomains", "medium", 1, "تعدد النطاقات الفرعية بشكل قد يُستخدم لتضليل المستخدم حول النطاق الحقيقي.")

        if "@" in (parsed.netloc or ""):
            add_sig("at_symbol_in_url", "high", 3, "وجود الرمز (@) داخل بنية الرابط، وهو أسلوب معروف لإخفاء النطاق الحقيقي.")

        if "xn--" in host:
            add_sig("punycode_idn_domain", "high", 3, "استخدام ترميز Punycode قد يُستغل لانتحال نطاقات معروفة.")

        if len(raw_url) > 85 or "%" in (parsed.path or "") or "%3d" in raw_url.lower():
            add_sig("long_or_encoded_url", "low", 1, "طول غير معتاد أو محارف مشفّرة داخل الرابط.")

        for bk in self.brand_keywords:
            if bk in host and ("-" in host or any(host.endswith(tld) for tld in self.suspicious_tlds)):
                add_sig(
                    "brand_keyword_in_suspicious_domain",
                    "high",
                    3,
                    f"ظهور اسم علامة معروفة ({bk}) داخل نطاق غير رسمي.",
                )
                break

        if parsed.scheme == "https" and not signals_text:
            notes.append("وجود بروتوكول HTTPS لا يُعدّ دليلًا مستقلًا على موثوقية الموقع.")
        elif not signals_text:
            notes.append("لم تُرصد خصائص تركيبية مريبة بارزة في شكل الرابط وحده، وهذا لا يثبت أمان الوجهة.")

        return (
            {
                "url_defanged": defang_url(raw_url),
                "domain": host.replace(".", "[.]"),
                "was_visited": False,
                "parse_valid": True,
                "signals": signals_text,
                "notes": notes,
            },
            indicator_items,
            url_score,
        )

    def analyze_many(self, urls: List[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
        url_reports: List[Dict[str, Any]] = []
        all_indicators: List[Dict[str, Any]] = []
        total_score = 0
        for u in urls:
            rep, inds, sc = self.analyze_one(u)
            url_reports.append(rep)
            all_indicators.extend(inds)
            total_score += sc
        return url_reports, all_indicators, total_score
