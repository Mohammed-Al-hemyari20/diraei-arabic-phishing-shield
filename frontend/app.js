import { createPayload, requestAnalysis, validateResponse, toUrlViewModel, AnalysisError } from "./api.js";
import { SAMPLES, findSample } from "./fixtures.js";

const $ = id => document.getElementById(id);
const state = { view: "home", demo: false, report: null, reportIsDemo: false, controller: null, generation: 0, busy: false };
const form = $("scan-form");
const message = $("message-text");
const url = $("url-input");
const source = $("message-source");
const levelInfo = {
  high: { label: "اشتباه مرتفع", title: "توقّف لحظة، وتحقق أولًا.", icon: "warning" },
  medium: { label: "اشتباه متوسط", title: "تستحق الرسالة تحققًا إضافيًا.", icon: "search" },
  low: { label: "مؤشرات منخفضة", title: "لا مؤشرات قوية ضمن هذا الفحص.", icon: "shield" },
  inconclusive: { label: "غير حاسم", title: "المعلومات لا تكفي لتقييم واضح.", icon: "info" }
};
const categories = {
  sensitive_info_request: "طلب بيانات حساسة", sensitive_data: "طلب بيانات حساسة",
  personal_data: "طلب معلومات شخصية", urgency: "الاستعجال والضغط",
  threat: "التهديد أو التخويف", reward_lure: "الإغراء والمكافآت",
  job_lure: "الإغراء بوظيفة", job_offer: "الوظائف والفرص",
  funding_lure: "الإغراء بالتمويل", financial_offer: "التمويل والاستثمار",
  impersonation: "انتحال جهة", aid_lure: "الإغراء بالمساعدات", aid_offer: "المساعدات والمنح",
  off_platform_contact: "طلب التواصل خارج القناة", benign_context: "سياق وقائي أو اعتيادي",
  url_signal: "خصائص الرابط", ip_address: "عنوان IP في الرابط",
  ml_semantic_pattern: "نمط لغوي رصده المصنّف"
};
const indicatorOrigins = {
  text: { icon: "message", label: "من النص" },
  url: { icon: "link", label: "من الرابط" },
  ml_model: { icon: "spark", label: "من المصنّف" }
};
const severities = { low: "محدودة", medium: "متوسطة", high: "قوية" };
const svgNS = "http://www.w3.org/2000/svg";

function icon(name) {
  const svg = document.createElementNS(svgNS, "svg");
  svg.classList.add("icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(svgNS, "use");
  use.setAttribute("href", "#i-" + name);
  svg.append(use);
  return svg;
}
function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function announce(text) {
  $("live-status").textContent = text;
}
function setBusy(busy) {
  state.busy = busy;
  form.setAttribute("aria-busy", String(busy));
  $("analyze-button").disabled = busy;
  $("analyze-button").querySelector(".spinner").hidden = !busy;
  $("analyze-button").querySelector(".button-search").hidden = busy;
  $("analyze-label").textContent = busy ? "جارٍ تجهيز النتيجة…" : state.demo ? "اعرض نتيجة المثال" : "حلّل المحتوى";
  [message, url, source].forEach(input => { input.disabled = busy; });
}
function cancelRequest() {
  state.generation += 1;
  state.controller?.abort();
  state.controller = null;
  setBusy(false);
}
function clearError() {
  $("form-error").hidden = true;
  $("error-title").textContent = "";
  $("error-detail").textContent = "";
  $("error-demo-action").hidden = true;
}
function showError(error) {
  $("error-title").textContent = error.message || "تعذر إكمال الطلب";
  $("error-detail").textContent = error.detail || "حاول مجددًا بعد قليل.";
  $("error-demo-action").hidden = !["network", "unavailable", "contract"].includes(error.kind);
  $("form-error").hidden = false;
  announce(error.message);
  $("form-error").scrollIntoView({ block: "nearest", behavior: "smooth" });
}
function syncForm() {
  const count = message.value.length;
  $("message-counter").textContent = count.toLocaleString("en-US") + " / 10,000";
  $("message-counter").classList.toggle("near-limit", count > 9500);
  let selected;
  try { selected = findSample(createPayload(message.value, url.value, source.value))?.id; } catch { selected = null; }
  document.querySelectorAll("[data-sample]").forEach(button => button.classList.toggle("selected", selected === button.dataset.sample));
}
function clearSensitive() {
  cancelRequest();
  form.reset();
  clearError();
  state.report = null;
  state.reportIsDemo = false;
  for (const id of ["indicators-list", "url-results", "recommendations-list", "limitations-list", "result-summary", "request-id"]) {
    $(id).replaceChildren();
  }
  syncForm();
}
function setDemo(enabled) {
  cancelRequest();
  state.demo = enabled;
  $("demo-toggle").setAttribute("aria-checked", String(enabled));
  $("demo-banner").hidden = !enabled;
  $("sample-picker").hidden = !enabled;
  $("demo-hint").hidden = !enabled;
  clearError();
  setBusy(false);
  announce(enabled ? "تم تفعيل عرض الأمثلة التوضيحية." : "تم إنهاء العرض التجريبي.");
}
function loadSample(id) {
  const sample = SAMPLES.find(entry => entry.id === id);
  if (!sample) return;
  cancelRequest();
  message.value = sample.input.message_text || "";
  url.value = sample.input.url || "";
  source.value = sample.input.source || "";
  clearError();
  syncForm();
  announce("تم تحميل مثال توضيحي. اضغط اعرض نتيجة المثال لتجربته.");
}
function showView(name, section) {
  document.querySelectorAll("[data-view]").forEach(view => { view.hidden = view.dataset.view !== name; });
  state.view = name;
  document.querySelectorAll("[data-nav]").forEach(link => {
    const active = link.dataset.nav === name && !section;
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  const titles = { home: "درع التصيد العربي — افهم قبل أن تتفاعل", scan: "فحص المحتوى — درع التصيد العربي", result: "نتيجة الفحص — درع التصيد العربي" };
  document.title = titles[name];
  if (section) {
    requestAnimationFrame(() => $(section)?.scrollIntoView({ behavior: "smooth", block: "start" }));
  } else {
    window.scrollTo({ top: 0, behavior: "instant" });
    if (name === "scan") $("scan-title").focus({ preventScroll: true });
    if (name === "result") $("result-title").focus({ preventScroll: true });
  }
}
function route() {
  const hash = location.hash.replace("#", "");
  if (hash === "result" && state.report) { renderReport(state.report); showView("result"); return; }
  if (hash === "scan" || hash === "result") {
    if (state.view === "result") clearSensitive();
    showView("scan");
    return;
  }
  if (state.view !== "home") clearSensitive();
  showView("home", ["how", "awareness"].includes(hash) ? hash : undefined);
}
function navigate(target) {
  if (target === "new-scan") { clearSensitive(); target = "scan"; }
  if (target === "scan" && state.view === "result") clearSensitive();
  if (location.hash === "#" + target) route();
  else location.hash = target;
}

function renderIndicators(entries) {
  const list = $("indicators-list");
  list.replaceChildren();
  $("indicators-count").textContent = entries.length ? entries.length.toLocaleString("ar") + " مؤشرات" : "بحسب التقرير";
  if (!entries.length) {
    const empty = element("div", "empty-indicators");
    empty.append(icon("info"), element("p", "", "لا يتضمن هذا التقرير مؤشرات محددة. غياب المؤشرات لا يضمن سلامة الرسالة أو موثوقية المرسل."));
    list.append(empty);
    return;
  }
  entries.forEach(entry => {
    const card = element("article", "indicator-item");
    const top = element("div", "indicator-title");
    top.append(element("h3", "", categories[entry.category] || "مؤشر يحتاج الانتباه"));
    const origin = element("span", "source-pill");
    const originInfo = indicatorOrigins[entry.source];
    origin.append(icon(originInfo.icon), document.createTextNode(originInfo.label));
    top.append(origin);
    card.append(top, element("p", "", entry.description));
    if (entry.evidence) {
      const evidence = element("blockquote", "evidence-quote", entry.evidence);
      evidence.setAttribute("dir", "auto");
      card.append(evidence);
    }
    const severityText = entry.severity === "benign"
      ? "إشارة وقائية في السياق؛ تُفسّر مع بقية الأدلة ولا تضمن السلامة."
      : "قوة الإشارة التقديرية: " + (severities[entry.severity] || "غير محددة") + " — لا تمثل احتمالًا إحصائيًا.";
    card.append(element("span", "indicator-severity", severityText));
    list.append(card);
  });
}
function renderUrls(entries) {
  $("url-results-card").hidden = entries.length === 0;
  const list = $("url-results");
  list.replaceChildren();
  entries.forEach(entry => {
    const model = toUrlViewModel(entry);
    const card = element("article", "url-result");
    if (model.hostname) {
      const host = element("h3", "url-domain", model.hostname);
      host.dir = "ltr";
      card.append(host);
    }
    if (model.value) {
      const value = element("code", "url-value", model.value);
      value.dir = "ltr";
      card.append(value);
    }
    if (model.findings.length) {
      const findings = element("ul", "url-findings");
      model.findings.forEach(value => findings.append(element("li", "", value)));
      card.append(findings);
    }
    if (!model.hostname && !model.value && !model.findings.length) {
      card.append(element("p", "", "أعاد الخادم بيانات للرابط، لكن تنسيق عرض تفاصيلها يحتاج إلى ضبط محوّل التكامل."));
    }
    card.append(element("p", "", "تحليل تركيبي فقط؛ لم تتم زيارة الرابط أو التحقق من محتوى الصفحة."));
    list.append(card);
  });
}
function renderReport(report) {
  const info = levelInfo[report.risk_level];
  $("result-hero").className = "result-hero risk-" + report.risk_level;
  $("result-icon").replaceChildren(icon(info.icon));
  $("risk-badge").textContent = info.label;
  $("result-title").textContent = info.title;
  $("result-summary").textContent = report.summary;
  renderIndicators(report.indicators);
  renderUrls(report.url_analysis);
  const recommendations = $("recommendations-list");
  recommendations.replaceChildren();
  report.recommendations.forEach(text => {
    const item = element("li");
    item.append(icon("check"), element("span", "", text));
    recommendations.append(item);
  });
  const limitations = $("limitations-list");
  limitations.replaceChildren();
  report.limitations.forEach(text => limitations.append(element("li", "", text)));
  $("request-id").textContent = (state.reportIsDemo ? "معرف المثال: " : "معرف الطلب: ") + report.request_id;
}

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (state.busy) return;
  clearError();
  let payload;
  let sample;
  try {
    payload = createPayload(message.value, url.value, source.value);
    if (state.demo) {
      sample = findSample(payload);
      if (!sample) throw new AnalysisError("demo", "اختر أحد الأمثلة التوضيحية", "وضع العرض يوضح نتائج ثابتة لأمثلة محددة. اختر مثالًا من القائمة، أو أوقف الوضع للاتصال بخدمة التحليل.");
    }
  } catch (error) { showError(error); return; }
  state.report = null;
  const token = ++state.generation;
  state.controller = new AbortController();
  setBusy(true);
  announce(state.demo ? "جارٍ تجهيز نتيجة المثال التوضيحي." : "تم إرسال الطلب إلى خدمة التحليل.");
  try {
    let report;
    if (sample) {
      await new Promise(resolve => setTimeout(resolve, 520));
      report = validateResponse(structuredClone(sample.report));
    } else {
      report = await requestAnalysis(payload, state.controller.signal);
    }
    if (token !== state.generation) return;
    state.report = report;
    state.reportIsDemo = Boolean(sample);
    state.controller = null;
    setBusy(false);
    navigate("result");
    announce(sample ? "تم عرض نتيجة مثال توضيحي، وليست فحصًا فعليًا." : "اكتمل التحليل ووصل التقرير.");
  } catch (error) {
    if (token !== state.generation || error.kind === "cancelled") return;
    setBusy(false);
    state.controller = null;
    showError(error);
  }
});

[message, url, source].forEach(input => input.addEventListener("input", () => { clearError(); syncForm(); }));
$("clear-form").addEventListener("click", () => { clearSensitive(); message.focus(); announce("تم مسح المدخلات."); });
$("demo-toggle").addEventListener("click", () => {
  setDemo(!state.demo);
  if (state.demo && !message.value.trim() && !url.value.trim()) loadSample("high");
});
$("exit-demo").addEventListener("click", () => { setDemo(false); clearSensitive(); navigate("scan"); });
$("error-demo-action").addEventListener("click", () => { setDemo(true); loadSample("high"); });
document.addEventListener("click", event => {
  const routeButton = event.target.closest("[data-route]");
  if (routeButton) navigate(routeButton.dataset.route);
  const sampleButton = event.target.closest("[data-sample]");
  if (sampleButton) loadSample(sampleButton.dataset.sample);
  const demoButton = event.target.closest("[data-demo-sample]");
  if (demoButton) { setDemo(true); loadSample(demoButton.dataset.demoSample); navigate("scan"); }
  const dialogButton = event.target.closest("[data-dialog]");
  if (dialogButton) $(dialogButton.dataset.dialog).showModal();
  const closeButton = event.target.closest("[data-close-dialog]");
  if (closeButton) closeButton.closest("dialog")?.close();
});
document.querySelectorAll("dialog").forEach(dialog => dialog.addEventListener("click", event => {
  if (event.target === dialog) {
    const bounds = dialog.getBoundingClientRect();
    if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) dialog.close();
  }
}));
window.addEventListener("hashchange", route);
window.addEventListener("pagehide", () => { state.controller?.abort(); });
syncForm();
route();
