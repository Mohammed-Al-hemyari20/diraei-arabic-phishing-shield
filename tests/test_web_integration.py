"""Verify the real Python response against the real JavaScript adapter."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

from app.main import app, rate_limiter

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def reset_limiter():
    rate_limiter.reset()
    yield
    rate_limiter.reset()


def test_only_frontend_files_are_served():
    with TestClient(app) as client:
        for path in ("/", "/index.html", "/app.js", "/api.js", "/config.js", "/styles.css",
                     "/assets/favicon.svg", "/assets/arabic-regular.ttf", "/assets/arabic-bold.ttf"):
            response = client.get(path)
            assert response.status_code == 200, path
        for path in ("/app/main.py", "/app/data/rules.json", "/requirements.txt", "/.env.example",
                     "/app/models/diraei_portable_model_v1.3.json.gz", "/%2e%2e/app/main.py"):
            assert client.get(path).status_code == 404, path


def test_real_backend_responses_pass_javascript_contract():
    if not shutil.which("node"):
        pytest.skip("Node.js is needed only for this cross-language developer check")
    cases = [
        {"message_text": "عاجل من مصرفك: سيتم إيقاف حسابك خلال ساعتين. أدخل الرقم السري فورًا.", "source": "sms"},
        {"message_text": "مرحبًا، تذكير بموعد الاجتماع غدًا الساعة العاشرة صباحًا."},
        {"url": "http://192.0.2.10/login"},
        {"url": "not_a_valid_url_string"},
        {"message_text": "اتصل بنا الآن"},
        {"message_text": "يرجى مراجعة طلبك عبر https://example.org/help", "source": "email"},
    ]
    with TestClient(app) as client:
        reports = []
        for payload in cases:
            response = client.post("/api/v1/analyze", json=payload)
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-store"
            reports.append(response.json())
    assert any(i["source"] == "ml_model" for r in reports for i in r["indicators"])
    assert {r["risk_level"] for r in reports} == {"high", "medium", "low", "inconclusive"}
    script = """
      import assert from 'node:assert/strict';
      import { validateResponse, toUrlViewModel } from './frontend/api.js';
      const reports = JSON.parse(await new Promise(resolve => {
        let input = ''; process.stdin.setEncoding('utf8');
        process.stdin.on('data', chunk => input += chunk);
        process.stdin.on('end', () => resolve(input));
      }));
      for (const report of reports) {
        validateResponse(report);
        for (const item of report.url_analysis) {
          const view = toUrlViewModel(item);
          assert.equal(view.value, item.url_defanged);
          assert.equal(view.hostname, item.domain);
          for (const note of item.notes) assert.ok(view.findings.includes(note));
        }
      }
      console.log('Real backend reports accepted by the frontend');
    """
    result = subprocess.run(["node", "--input-type=module", "-e", script],
                            input=json.dumps(reports, ensure_ascii=False),
                            text=True, capture_output=True, cwd=ROOT, timeout=30)
    assert result.returncode == 0, result.stderr
