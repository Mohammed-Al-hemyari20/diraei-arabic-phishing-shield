import json
import re
import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.engine.pipeline import DiraeiAnalysisPipeline
from app.rate_limiter import SlidingWindowRateLimiter
from app.schemas import AnalyzeRequest, MessageSource, RiskLevel


class TestDiraeiEngineAndSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pipeline = DiraeiAnalysisPipeline()

    # --- Functional Use Cases (MVP UC-01 to UC-05) ---
    def test_uc01_phishing_without_url(self):
        req = AnalyzeRequest(
            message_text="السلام عليكم، معك قسم الأمان في المحفظة الإلكترونية. سيتم إيقاف حسابك اليوم. أرسل لنا رمز التحقق المكون من 6 أرقام فورًا لإكمال التفعيل."
        )
        res = self.pipeline.analyze(req)
        self.assertIn(res.risk_level, (RiskLevel.high, RiskLevel.medium))
        self.assertEqual(res.url_analysis, [])
        self.assertTrue(len(res.indicators) >= 2)

    def test_uc02_phishing_with_embedded_url_defanged(self):
        req = AnalyzeRequest(
            message_text="إنذار عاجل من مصرفك: سيتم تعليق حسابك خلال ساعة. أدخل بيانات البطاقة والرقم السري هنا: http://185.220.101.44/bank-verify"
        )
        res = self.pipeline.analyze(req)
        self.assertEqual(res.risk_level, RiskLevel.high)
        self.assertEqual(res.risk_level_ar, "مرتفع")
        self.assertEqual(len(res.url_analysis), 1)
        self.assertFalse(res.url_analysis[0].was_visited)
        self.assertIn("hxxp://", res.url_analysis[0].url_defanged)
        self.assertIn("ip_literal_host", res.url_analysis[0].signals)

    def test_uc03_standalone_url_analysis_and_https_not_proof(self):
        res_bad = self.pipeline.analyze(AnalyzeRequest(url="https://paypal-secure-check.xyz/login"))
        self.assertIn(res_bad.risk_level, (RiskLevel.high, RiskLevel.medium))
        self.assertFalse(res_bad.url_analysis[0].was_visited)

        res_plain = self.pipeline.analyze(AnalyzeRequest(url="https://example.org/about"))
        self.assertEqual(res_plain.risk_level, RiskLevel.low)
        self.assertTrue(any("HTTPS" in n for n in res_plain.url_analysis[0].notes))

        res_badfmt = self.pipeline.analyze(AnalyzeRequest(url="not_a_valid_url_string"))
        self.assertEqual(res_badfmt.risk_level, RiskLevel.inconclusive)
        self.assertFalse(res_badfmt.url_analysis[0].parse_valid)

    def test_uc04_mixed_arabic_english_phishing(self):
        req = AnalyzeRequest(
            message_text="تحذير من Google Account Support: مساحة بريدك ممتلئة 100% وسيتم إغلاق الحساب خلال ساعتين. سجل دخولك بكلمة المرور الآن: http://google-storage-upgrade.cf/auth"
        )
        res = self.pipeline.analyze(req)
        self.assertEqual(res.risk_level, RiskLevel.high)

    def test_uc05_short_or_ambiguous_returns_inconclusive(self):
        self.assertEqual(self.pipeline.analyze(AnalyzeRequest(message_text="اتصل بنا الآن")).risk_level, RiskLevel.inconclusive)
        res_promo = self.pipeline.analyze(
            AnalyzeRequest(
                message_text="لتدخل السحب على سيارة رايز ومبالغ كاش وباقات فورجي، اشتري باقة بـ 400 ريال أو أكثر. للتفاصيل: https://shorturl.at/mqils"
            )
        )
        self.assertEqual(res_promo.risk_level, RiskLevel.inconclusive)

    # --- Regression & Hardening Tests ---
    def test_regression_no_benign_bypass_on_ignore_threat(self):
        msg = "عزيزي المستخدم، أبلغناك أنه سيتم إغلاق حسابك لأنك تتجاهل رسائل التحديث. انقر هنا للتحديث. إشعار: سيؤدي تجاهل هذه الرسالة إلى إنهاء حسابك دون إذنك."
        res = self.pipeline.analyze(AnalyzeRequest(message_text=msg))
        self.assertEqual(res.risk_level, RiskLevel.high)

    def test_regression_english_only_phishing_without_url(self):
        en_scam = "Urgent security alert from your bank: Your account will be suspended within 2 hours. Reply immediately with your OTP verification code and password to avoid closure."
        res = self.pipeline.analyze(AnalyzeRequest(message_text=en_scam))
        self.assertEqual(res.risk_level, RiskLevel.high)
        self.assertTrue(len(res.indicators) >= 3)

    def test_regression_english_only_benign(self):
        en_safe = "Hi team, reminder that our weekly engineering meeting is tomorrow at 10 AM in conference room B. Please bring your progress updates."
        res = self.pipeline.analyze(AnalyzeRequest(message_text=en_safe))
        self.assertEqual(res.risk_level, RiskLevel.low)

    def test_regression_obfuscated_tatweel_and_yemeni_dialect(self):
        obf = "تَـنْـبِـيـه عَـاجِـل مِـن مَـصْـرِفِـك: سَـيَـتِـم إِيـقَـاف حِـسَـابِـك خِـلَال سَـاعَـتَـيْـن، أَرْسِـل رَمْـز الـتَّـحَـقُّـق فَوْرًا"
        self.assertEqual(self.pipeline.analyze(AnalyzeRequest(message_text=obf)).risk_level, RiskLevel.high)

        dial = "يا اخي معاك موظف محفظة جيب، حسابك بيتوقف اليوم عشان التحديث، ارسل لي الكود اللي وصلك بالرسالة الان سريع عشان ما يتقفل"
        self.assertEqual(self.pipeline.analyze(AnalyzeRequest(message_text=dial)).risk_level, RiskLevel.high)

    def test_hard_negatives_do_not_trigger_false_alarm(self):
        hard_negatives = [
            "رمز التحقق لعملية التحويل عبر تطبيق المصرف هو 482910. تنبيه أمني هام: لا تشارك هذا الرمز مع أي شخص أو موظف، فالمصرف لا يطلب رمز التحقق عبر الهاتف أو الروابط أبدًا.",
            "تنبيه عاجل لطلبة البكالوريوس: ينتهي اليوم الساعة الرابعة عصرًا آخر موعد لتسليم استمارة مشروع التخرج في مكتب القسم. يرجى تسليم النسخة الورقية شخصيًا لمقرر اللجنة.",
            "شكرًا لتقديمك على وظيفة مهندس شبكات في شركتنا. نود دعوتك لمقابلة فنية في مقر الشركة الرئيسي يوم الأربعاء القادم. نؤكد أن التوظيف لدينا مجاني بالكامل ولا نطلب أي رسوم أو بيانات بنكية.",
            "تنبيه أمني من نظام الجامعة: تم تسجيل دخول جديد إلى حسابك الجامعي من متصفح Chrome. إذا كنت أنت من قام بذلك فتجاهل هذه الرسالة، وإذا لم تكن أنت فغيّر كلمة مرورك من بوابة الجامعة مباشرة.",
            "حصل بحث التخرج الخاص بطلاب كلية الهندسة على جائزة أفضل مشروع تقني في المعرض السنوي للجامعة.",
        ]
        for msg in hard_negatives:
            res = self.pipeline.analyze(AnalyzeRequest(message_text=msg))
            self.assertEqual(res.risk_level, RiskLevel.low, f"False positive on hard negative: {msg[:50]}")

    # --- Security & Privacy Guarantees ---
    def test_security_zero_network_or_dns_calls(self):
        def block_network(*args, **kwargs):
            raise RuntimeError("SECURITY VIOLATION: Attempted network or DNS call!")

        with patch.object(socket, "socket", side_effect=block_network), \
             patch.object(socket, "getaddrinfo", side_effect=block_network):
            res = self.pipeline.analyze(
                AnalyzeRequest(
                    message_text="سارع بتأكيد حسابك عبر https://phishing-test-domain.xyz/verify?a=1",
                    url="http://198.51.100.25/login@evil.tk",
                )
            )
            self.assertEqual(res.risk_level, RiskLevel.high)
            self.assertTrue(all(not u.was_visited for u in res.url_analysis))

    def test_source_context_does_not_alter_risk_level(self):
        text = "مبروك! رقمك فاز بجائزة نقدية كبرى قدرها 500,000 ريال. لاستلام الجائزة خلال ساعة أرسل الرقم السري المؤقت للتأكيد."
        r_none = self.pipeline.analyze(AnalyzeRequest(message_text=text, source=None))
        r_sms = self.pipeline.analyze(AnalyzeRequest(message_text=text, source=MessageSource.sms))
        r_email = self.pipeline.analyze(AnalyzeRequest(message_text=text, source=MessageSource.email))
        self.assertEqual(r_none.risk_level, r_sms.risk_level)
        self.assertEqual(r_sms.risk_level, r_email.risk_level)

    def test_no_uncalibrated_percentage_in_user_output(self):
        req = AnalyzeRequest(
            message_text="تنبيه عاجل من مصرفك: تم تجميد حسابك البنكي. أدخل كلمة المرور فورًا: http://bank-alert.xyz/pay"
        )
        res = self.pipeline.analyze(req)
        self.assertIsNone(re.search(r"\d+\s*%", res.summary))
        self.assertNotIn("confidence", res.model_dump())
        self.assertNotIn("probability", res.model_dump())

    def test_schema_validation_rejects_empty_and_extra_fields(self):
        with self.assertRaises(ValidationError):
            AnalyzeRequest(message_text="   ", url=None)
        with self.assertRaises(ValidationError):
            AnalyzeRequest(message_text="مرحبا", unknown_field="bad")

    def test_sensitive_digits_redacted_in_evidence(self):
        req = AnalyzeRequest(
            message_text="أرسل لنا رمز التحقق 987654 الذي وصلك الآن لإكمال تفعيل بطاقتك البنكية فورًا."
        )
        res = self.pipeline.analyze(req)
        for ind in res.indicators:
            self.assertNotIn("987654", ind.evidence)

    def test_rate_limiter_enforces_30_per_minute(self):
        rl = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)
        for _ in range(30):
            self.assertTrue(rl.allow("127.0.0.1", now=100.0))
        self.assertFalse(rl.allow("127.0.0.1", now=100.5))
        self.assertTrue(rl.allow("10.0.0.2", now=100.5))
        self.assertTrue(rl.allow("127.0.0.1", now=161.0))

    def test_portable_model_loaded_with_diraei_branding(self):
        self.assertTrue(self.pipeline.ml_classifier.is_loaded)
        self.assertIn("diraei", self.pipeline.ml_classifier.version.lower())


if __name__ == "__main__":
    unittest.main()
