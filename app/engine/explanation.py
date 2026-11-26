from __future__ import annotations
from typing import Any, Dict, List

from app.schemas import IndicatorItem, RiskLevel, UrlAnalysisItem


class ExplanationBuilder:
    """Generates clear Arabic summary, tailored safety recommendations, and honest limitations."""

    def build(
        self,
        risk_level: RiskLevel,
        bundle: Dict[str, Any],
        ml_contributed: bool,
    ) -> Dict[str, Any]:
        raw_indicators = bundle["indicators"]
        categories = {ind["category"] for ind in raw_indicators if int(ind.get("weight", 0)) > 0}

        public_indicators: List[IndicatorItem] = [
            IndicatorItem(
                category=ind["category"],
                evidence=ind["evidence"],
                source=ind["source"],
                severity=ind["severity"],
                description=ind["description"],
            )
            for ind in raw_indicators
        ]

        if ml_contributed and risk_level in (RiskLevel.medium, RiskLevel.high):
            public_indicators.append(
                IndicatorItem(
                    category="ml_semantic_pattern",
                    evidence="النمط اللغوي العام للرسالة",
                    source="ml_model",
                    severity="medium" if risk_level == RiskLevel.medium else "high",
                    description="رصد نموذج التعلم الآلي العربي تشابهًا في الأسلوب والصياغة مع أنماط رسائل تصيّد معروفة.",
                )
            )

        url_items: List[UrlAnalysisItem] = [UrlAnalysisItem(**rep) for rep in bundle["url_reports"]]

        return {
            "summary": self._build_summary(risk_level, bundle, ml_contributed),
            "indicators": public_indicators,
            "url_analysis": url_items,
            "recommendations": self._build_recommendations(risk_level, categories, bundle["has_urls"]),
            "limitations": self._build_limitations(bundle["has_urls"]),
        }

    def _build_summary(self, risk_level: RiskLevel, bundle: Dict[str, Any], ml_contributed: bool) -> str:
        pos_cnt = bundle["positive_count"]
        if risk_level == RiskLevel.high:
            return (
                f"رُصدت مؤشرات اشتباه قوية ({pos_cnt} مؤشر نصي/رابط"
                + (" مدعومة بنموذج الذكاء الاصطناعي" if ml_contributed else "")
                + ") تتطابق مع أساليب التصيد الاحتيالي؛ يُنصح بعدم التفاعل مع الرسالة."
            )
        if risk_level == RiskLevel.medium:
            return "تتضمن الرسالة مؤشرات تستدعي الحذر والتحقق المستقل قبل اتخاذ أي إجراء أو مشاركة أي بيانات."
        if risk_level == RiskLevel.inconclusive:
            return "الأدلة المتاحة غير كافية أو متعارضة لإصدار تقييم مرجّح؛ يرجى التحقق من هوية المرسل عبر قناة رسمية مستقلة."
        return "لم يرصد النظام مؤشرات تصيّد قوية ضمن نطاق التحليل الحالي، لكن ذلك لا يعني ضمان أمان الرسالة بصورة قاطعة."

    def _build_recommendations(self, risk_level: RiskLevel, categories: set[str], has_urls: bool) -> List[str]:
        recs: List[str] = []
        if "sensitive_info_request" in categories:
            recs.append("لا تشارك أبدًا رموز التحقق (OTP) أو كلمات المرور أو بيانات بطاقتك البنكية عبر الرسائل أو الروابط.")
        if "funding_lure" in categories or "aid_lure" in categories or "reward_lure" in categories:
            recs.append("لا تدفع أي رسوم رمزية أو مسبقة لاستلام جائزة أو طرد أو تمويل أو مساعدة.")
        if "impersonation" in categories or "threat" in categories:
            recs.append("تحقق من صحة الإشعار بالتواصل مباشرة مع الجهة عبر رقمها المطبوع خلف البطاقة أو تطبيقها الرسمي، وليس عبر الأرقام أو الروابط الواردة في الرسالة.")
        if "off_platform_contact" in categories or "job_lure" in categories:
            recs.append("احذر من الانتقال إلى محادثات خاصة (واتساب/تيليجرام) أو إرسال وثائق شخصية لعروض عمل غير موثّقة.")
        if has_urls or "url_signal" in categories:
            recs.append("تجنب النقر على الروابط المجهولة أو المختصرة، وافتح الموقع الرسمي للجهة بكتابة عنوانه يدويًا في المتصفح.")

        if not recs:
            if risk_level == RiskLevel.inconclusive:
                recs.append("تحقق من هوية المرسل وسياق الرسالة عبر قناة رسمية مستقلة قبل الرد أو النقر.")
            else:
                recs.append("ابقِ حذرًا عند التعامل مع أي طلب مفاجئ للمال أو البيانات، حتى في غياب مؤشرات واضحة.")
        return recs

    def _build_limitations(self, has_urls: bool) -> List[str]:
        lims = [
            "هذا التحليل أداة مساعدة مبدئية لاتخاذ القرار، ولا يُعدّ ضمانًا قاطعًا للسلامة أو إثباتًا نهائيًا للاحتيال.",
            "لا يحتفظ النظام بنص رسالتك أو روابطك بعد إتمام التحليل.",
        ]
        if has_urls:
            lims.append("تم فحص خصائص الرابط شكليًا ومحليًا فقط دون فتح الصفحة أو فحص محتواها أو سمعتها عبر الإنترنت.")
        return lims
