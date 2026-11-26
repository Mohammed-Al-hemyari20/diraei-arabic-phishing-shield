import test from "node:test";
import assert from "node:assert/strict";
import { createPayload, validateResponse, toUrlViewModel, requestAnalysis, AnalysisError } from "../frontend/api.js";
import { SAMPLES, findSample } from "../frontend/fixtures.js";
import { readFile } from "node:fs/promises";

test("the form offers every documented message source plus an empty option", async () => {
  const html = await readFile(new URL("../frontend/index.html", import.meta.url), "utf8");
  const select = html.match(/<select id="message-source"[^>]*>([\s\S]*?)<\/select>/)[1];
  const values = Array.from(select.matchAll(/<option value="([^"]*)"/g), entry => entry[1]);
  assert.deepEqual(values, ["", "sms", "whatsapp", "email", "web_ad", "other"]);
});

test("text-only requests preserve the original message for evidence matching", () => {
  const text = "  لا تشارك رمز التحقق <script>alert(1)</script>  ";
  assert.deepEqual(createPayload(text, "", ""), { message_text: text, url: null, source: null });
});
test("URL-only requests keep the entered URL as data", () => {
  const url = "https://example.com/a?token=sample";
  assert.deepEqual(createPayload("  ", url, "other"), { message_text: null, url, source: "other" });
});
test("rejects empty, oversized, incorrectly typed, and unknown-source requests", () => {
  for (const args of [[" ", "\n", ""], ["a".repeat(10001), "", ""], ["", "a".repeat(2049), ""], [null, "", ""], ["رسالة", "", "unknown"]]) {
    assert.throws(() => createPayload(...args), AnalysisError);
  }
});
test("all four fixed examples match the API schema and exact example input", () => {
  assert.deepEqual(new Set(SAMPLES.map(sample => sample.report.risk_level)), new Set(["low", "medium", "high", "inconclusive"]));
  for (const sample of SAMPLES) {
    assert.equal(validateResponse(sample.report), sample.report);
    assert.equal(findSample(sample.input)?.id, sample.id);
  }
});
test("arbitrary user content never receives a canned example result", () => {
  assert.equal(findSample(createPayload("أي رسالة جديدة لم تُكتب ضمن الأمثلة", "", "")), undefined);
  const changed = { ...SAMPLES[0].input, message_text: SAMPLES[0].input.message_text + " تعديل" };
  assert.equal(findSample(changed), undefined);
});
test("an unknown risk level or incomplete report is a contract error", () => {
  assert.throws(() => validateResponse({ ...SAMPLES[0].report, risk_level: "safe" }), AnalysisError);
  assert.throws(() => validateResponse({ ...SAMPLES[0].report, request_id: "" }), AnalysisError);
  assert.throws(() => validateResponse({ ...SAMPLES[0].report, indicators: [{ evidence: "x" }] }), AnalysisError);
});
test("machine-learning indicators use the actual backend source name", () => {
  const report = { ...SAMPLES[0].report, indicators: [{
    category: "ml_semantic_pattern", evidence: "النمط اللغوي العام للرسالة",
    source: "ml_model", severity: "medium", description: "نمط رصده المصنّف"
  }] };
  assert.equal(validateResponse(report), report);
  assert.throws(() => validateResponse({ ...report, indicators: [{ ...report.indicators[0], source: "unknown" }] }), AnalysisError);
});
test("real URL fields show the defanged value, translated signals, and backend notes", () => {
  const model = toUrlViewModel({
    url_defanged: "hxxp://192[.]0[.]2[.]10/login", url: "http://unused.example",
    domain: "192[.]0[.]2[.]10", was_visited: false, parse_valid: true,
    signals: ["ip_literal_host", "future_signal"], notes: ["لم تتم زيارة الرابط."]
  });
  assert.equal(model.value, "hxxp://192[.]0[.]2[.]10/login");
  assert.equal(model.hostname, "192[.]0[.]2[.]10");
  assert.deepEqual(model.findings, ["عنوان IP رقمي بدل اسم نطاق.", "future_signal", "لم تتم زيارة الرابط."]);
});
test("URL view adapter only reads display fields, including unusual Unicode strings", () => {
  assert.deepEqual(toUrlViewModel({ host: "مثال.example", url: "<img src=x onerror=alert(1)>", findings: [{ description: "خاصية" }] }), {
    hostname: "مثال.example", value: "<img src=x onerror=alert(1)>", findings: ["خاصية"]
  });
  assert.deepEqual(toUrlViewModel(null), { hostname: "", value: "", findings: [] });
});
test("network requests go only to the configured analysis endpoint, never to the supplied URL", async () => {
  const previousFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (endpoint, options) => {
    calls.push({ endpoint, options });
    return new Response(JSON.stringify(SAMPLES[0].report), { headers: { "content-type": "application/json" } });
  };
  try {
    const payload = createPayload("", "https://untrusted.example/path", "");
    const report = await requestAnalysis(payload);
    assert.equal(report.risk_level, "high");
    assert.equal(calls.length, 1);
    assert.equal(calls[0].endpoint, "/api/v1/analyze");
    assert.equal(calls[0].options.method, "POST");
    assert.equal(calls[0].options.cache, "no-store");
    assert.deepEqual(JSON.parse(calls[0].options.body), payload);
  } finally { globalThis.fetch = previousFetch; }
});
test("unavailable endpoint, rate limit, invalid JSON and network failure return errors without demo fallback", async () => {
  const previousFetch = globalThis.fetch;
  const cases = [
    [() => new Response("", { status: 404 }), "unavailable"],
    [() => new Response("", { status: 429 }), "http"],
    [() => new Response("{", { headers: { "content-type": "application/json" } }), "contract"],
    [() => { throw new Error("Network failure"); }, "network"]
  ];
  try {
    for (const [response, kind] of cases) {
      globalThis.fetch = async () => response();
      await assert.rejects(requestAnalysis(SAMPLES[0].input), error => error instanceof AnalysisError && error.kind === kind);
    }
  } finally { globalThis.fetch = previousFetch; }
});
