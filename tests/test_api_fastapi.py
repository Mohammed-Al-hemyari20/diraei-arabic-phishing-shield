"""FastAPI endpoint, Swagger OpenAPI, and docs-hiding integration tests (run with: pytest -v)."""
import json
import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from app.main import app, create_app, rate_limiter


@pytest.fixture(autouse=True)
def reset_limiter():
    rate_limiter.reset()
    yield
    rate_limiter.reset()


client = TestClient(app)


def test_root_and_health_endpoints():
    r_root = client.get("/")
    assert r_root.status_code == 200
    assert "text/html" in r_root.headers["content-type"]
    assert 'id="scan-form"' in r_root.text
    assert client.get("/api/v1/info").json()["service"] == "diraei-arabic-phishing-shield"

    r = client.get("/api/v1/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["service"] == "diraei-arabic-phishing-shield"
    assert body["brand_en"] == "Diraei — Arabic Phishing Shield"
    assert body["network_calls_enabled"] is False
    assert body["ml_loaded"] is True
    assert "diraei" in body["ml_version"]


def test_openapi_swagger_schema_has_no_defs_resolver_error():
    r_docs = client.get("/docs")
    assert r_docs.status_code == 200

    schema = client.get("/openapi.json").json()
    post_op = schema["paths"]["/api/v1/analyze"]["post"]
    assert "requestBody" in post_op
    req_body_str = json.dumps(post_op["requestBody"])
    assert "$defs" not in req_body_str
    assert "$ref" not in req_body_str
    props = post_op["requestBody"]["content"]["application/json"]["schema"]["properties"]
    assert "message_text" in props and "url" in props and "source" in props


def test_production_mode_hides_docs_cleanly():
    prod_app = create_app(enable_docs=False)
    prod_client = TestClient(prod_app)

    assert prod_client.get("/docs").status_code == 404
    assert prod_client.get("/redoc").status_code == 404
    assert prod_client.get("/openapi.json").status_code == 404
    assert prod_client.get("/api/v1/health").json()["docs_enabled"] is False

    # Core analyze endpoint still works identically when docs are hidden
    r = prod_client.post(
        "/api/v1/analyze",
        json={"message_text": "عاجل من مصرفك: سيتم إيقاف حسابك خلال ساعتين. أدخل الرقم السري فورًا."},
    )
    assert r.status_code == 200
    assert r.json()["risk_level"] == "high"


def test_analyze_success_and_contract():
    r = client.post(
        "/api/v1/analyze",
        json={
            "message_text": "عاجل من مصرفك: سيتم إيقاف حسابك خلال ساعتين. أدخل الرقم السري عبر: http://bank-check.xyz/pay",
            "url": None,
            "source": "sms",
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["risk_level"] == "high"
    assert data["risk_level_ar"] == "مرتفع"
    assert "request_id" in data
    assert len(data["indicators"]) >= 2
    assert len(data["url_analysis"]) == 1
    assert data["url_analysis"][0]["was_visited"] is False


def test_analyze_empty_returns_400():
    r = client.post("/api/v1/analyze", json={"message_text": "   ", "url": None})
    assert r.status_code == 400
    assert "request_id" in r.json()


def test_analyze_malformed_json_returns_422():
    r = client.post("/api/v1/analyze", content="{bad-json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422


def test_analyze_oversized_text_returns_413():
    r = client.post("/api/v1/analyze", json={"message_text": "أ" * 10050})
    assert r.status_code == 413


def test_rate_limiting_returns_429():
    payload = {"message_text": "مرحبًا، تذكير بموعد الاجتماع غدًا الساعة العاشرة صباحًا."}
    for _ in range(30):
        resp = client.post("/api/v1/analyze", json=payload)
        assert resp.status_code == 200
    blocked = client.post("/api/v1/analyze", json=payload)
    assert blocked.status_code == 429
