from __future__ import annotations
from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_MESSAGE_LENGTH = 10_000
MAX_URL_LENGTH = 2_048


class MessageSource(str, Enum):
    sms = "sms"
    whatsapp = "whatsapp"
    email = "email"
    web_ad = "web_ad"
    other = "other"


class RiskLevel(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    inconclusive = "inconclusive"


RISK_LEVEL_AR = {
    RiskLevel.low: "منخفض",
    RiskLevel.medium: "متوسط",
    RiskLevel.high: "مرتفع",
    RiskLevel.inconclusive: "غير حاسم",
}


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message_text: Optional[str] = Field(default=None, description="نص الرسالة المراد تحليلها")
    url: Optional[str] = Field(default=None, description="رابط منفصل اختياري يُفحص نصيًا فقط دون فتحه")
    source: Optional[MessageSource] = Field(
        default=None,
        description="مصدر الرسالة للسياق فقط ولا يغيّر مستوى الخطورة وحده",
    )

    @field_validator("message_text", "url", mode="before")
    @classmethod
    def strip_whitespace(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("يجب أن يكون الحقل نصًا صالحًا.")
        cleaned = value.strip()
        return cleaned if cleaned else None

    @model_validator(mode="after")
    def validate_presence(self) -> "AnalyzeRequest":
        if not self.message_text and not self.url:
            raise ValueError("يجب إدخال نص الرسالة أو رابط واحد على الأقل للتحليل.")
        return self


class IndicatorItem(BaseModel):
    category: str
    evidence: str
    source: str
    severity: str
    description: str


class UrlAnalysisItem(BaseModel):
    url_defanged: str
    domain: str
    was_visited: bool = False
    parse_valid: bool = True
    signals: List[str] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)


class AnalyzeResponse(BaseModel):
    request_id: str
    risk_level: RiskLevel
    risk_level_ar: str
    summary: str
    indicators: List[IndicatorItem] = Field(default_factory=list)
    url_analysis: List[UrlAnalysisItem] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
