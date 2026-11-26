from __future__ import annotations
import logging
import os
import uuid
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError

from app.engine.pipeline import DiraeiAnalysisPipeline
from app.rate_limiter import SlidingWindowRateLimiter
from app.schemas import (
    MAX_MESSAGE_LENGTH,
    MAX_URL_LENGTH,
    AnalyzeRequest,
    AnalyzeResponse,
)

# Privacy-safe logging: never log message_text, url, or raw request body
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("diraei.api")

APP_VERSION = "1.3.0"
SERVICE_NAME = "diraei-arabic-phishing-shield"
BRAND_AR = "درعي — درع التصيد العربي"
BRAND_EN = "Diraei — Arabic Phishing Shield"
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

# Compatible HTTP status constants (eliminates Starlette deprecation warnings on Python 3.13+)
HTTP_413_CONTENT_TOO_LARGE = getattr(status, "HTTP_413_CONTENT_TOO_LARGE", 413)
HTTP_422_UNPROCESSABLE_CONTENT = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422)

MAX_BODY_BYTES = int(os.getenv("DIRAEI_MAX_BODY_BYTES", str(32 * 1024)))
RATE_LIMIT_MAX = int(os.getenv("DIRAEI_RATE_LIMIT_PER_MIN", "30"))
CORS_ORIGINS = [
    o.strip()
    for o in os.getenv("DIRAEI_CORS_ORIGINS", "").split(",")
    if o.strip()
]

# Explicit, self-contained OpenAPI schema (zero $defs / $ref -> zero Swagger resolver errors)
ANALYZE_OPENAPI_BODY = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "properties": {
                        "message_text": {
                            "type": ["string", "null"],
                            "description": "نص الرسالة المراد تحليلها",
                        },
                        "url": {
                            "type": ["string", "null"],
                            "description": "رابط منفصل اختياري يُفحص نصيًا فقط دون فتحه",
                        },
                        "source": {
                            "type": ["string", "null"],
                            "enum": ["sms", "whatsapp", "email", "web_ad", "other", None],
                            "description": "مصدر الرسالة للسياق فقط ولا يغيّر مستوى الخطورة وحده",
                        },
                    },
                },
                "example": {
                    "message_text": "عاجل من مصرفك: سيتم إيقاف حسابك خلال ساعتين. أدخل الرقم السري هنا: http://185.220.101.44/bank",
                    "url": None,
                    "source": "sms",
                },
            }
        },
    }
}

pipeline = DiraeiAnalysisPipeline()
rate_limiter = SlidingWindowRateLimiter(max_requests=RATE_LIMIT_MAX, window_seconds=60)


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def create_app(enable_docs: Optional[bool] = None) -> FastAPI:
    """Create the Diraei FastAPI application.

    Set environment variable DIRAEI_ENABLE_DOCS=false in public production to hide
    /docs, /redoc, and /openapi.json. Defaults to true for local team integration.
    """
    if enable_docs is None:
        docs_enabled = os.getenv("DIRAEI_ENABLE_DOCS", "true").strip().lower() == "true"
    else:
        docs_enabled = bool(enable_docs)

    application = FastAPI(
        title=f"{BRAND_EN} API | {BRAND_AR}",
        version=APP_VERSION,
        description="محرك تحليل رسائل التصيد الاحتيالي باللغة العربية (القواعد + تحليل الروابط المحلي + التعلم الآلي المحمول).",
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        rid = str(uuid.uuid4())
        logger.warning("request_id=%s status=422 event=invalid_json_or_schema", rid)
        return JSONResponse(
            status_code=HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "request_id": rid,
                "error": "تعذر قراءة صيغة الطلب أو التحقق من الحقول المطلوبة.",
            },
        )

    @application.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        rid = str(uuid.uuid4())
        logger.error("request_id=%s status=500 event=internal_error type=%s", rid, type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "request_id": rid,
                "error": "حدث خطأ داخلي غير متوقع. يرجى المحاولة لاحقًا.",
            },
        )

    @application.middleware("http")
    async def prevent_analysis_caching(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @application.get("/", include_in_schema=False)
    async def root() -> FileResponse:
        return FileResponse(FRONTEND_DIR / "index.html", headers={"Cache-Control": "no-cache"})

    @application.get("/api/v1/info")
    async def service_info() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": SERVICE_NAME,
            "brand_ar": BRAND_AR,
            "brand_en": BRAND_EN,
            "version": APP_VERSION,
        }

    @application.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": SERVICE_NAME,
            "brand_ar": BRAND_AR,
            "brand_en": BRAND_EN,
            "version": APP_VERSION,
            "docs_enabled": docs_enabled,
            "ml_loaded": pipeline.ml_classifier.is_loaded,
            "ml_version": pipeline.ml_classifier.version,
            "network_calls_enabled": False,
        }

    @application.post("/api/v1/analyze", response_model=AnalyzeResponse, openapi_extra=ANALYZE_OPENAPI_BODY)
    async def analyze_message(request: Request) -> Any:
        rid = str(uuid.uuid4())

        if not rate_limiter.allow(_client_key(request)):
            logger.warning("request_id=%s status=429 event=rate_limited", rid)
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "request_id": rid,
                    "error": "تم تجاوز الحد المسموح لعدد الطلبات في الدقيقة. يرجى الانتظار قليلًا.",
                },
            )

        raw_body = await request.body()
        if len(raw_body) > MAX_BODY_BYTES:
            logger.warning("request_id=%s status=413 event=body_too_large", rid)
            return JSONResponse(
                status_code=HTTP_413_CONTENT_TOO_LARGE,
                content={
                    "request_id": rid,
                    "error": "حجم الطلب يتجاوز الحد الأقصى المسموح به.",
                },
            )

        try:
            payload = await request.json()
        except Exception:
            logger.warning("request_id=%s status=422 event=malformed_json", rid)
            return JSONResponse(
                status_code=HTTP_422_UNPROCESSABLE_CONTENT,
                content={"request_id": rid, "error": "صيغة JSON غير صالحة."},
            )

        if not isinstance(payload, dict):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"request_id": rid, "error": "مدخلات الطلب غير صالحة."},
            )

        msg = payload.get("message_text")
        url = payload.get("url")
        if isinstance(msg, str) and len(msg) > MAX_MESSAGE_LENGTH:
            logger.warning("request_id=%s status=413 event=message_too_long", rid)
            return JSONResponse(
                status_code=HTTP_413_CONTENT_TOO_LARGE,
                content={
                    "request_id": rid,
                    "error": f"يتجاوز نص الرسالة الحد الأقصى ({MAX_MESSAGE_LENGTH} حرف).",
                },
            )
        if isinstance(url, str) and len(url) > MAX_URL_LENGTH:
            logger.warning("request_id=%s status=413 event=url_too_long", rid)
            return JSONResponse(
                status_code=HTTP_413_CONTENT_TOO_LARGE,
                content={
                    "request_id": rid,
                    "error": f"يتجاوز طول الرابط الحد الأقصى ({MAX_URL_LENGTH} حرف).",
                },
            )

        try:
            req_model = AnalyzeRequest.model_validate(payload)
        except ValidationError:
            logger.warning("request_id=%s status=400 event=invalid_fields", rid)
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "request_id": rid,
                    "error": "يجب تقديم نص رسالة أو رابط صالح ضمن الحقول المسموحة فقط.",
                },
            )

        response = pipeline.analyze(req_model, request_id=rid)
        logger.info(
            "request_id=%s status=200 risk_level=%s indicators=%d urls=%d",
            rid,
            response.risk_level.value,
            len(response.indicators),
            len(response.url_analysis),
        )
        return response

    # API routes take priority. Expose only frontend/, never the project root.
    application.mount("/", StaticFiles(directory=FRONTEND_DIR), name="frontend")
    return application


app = create_app()
