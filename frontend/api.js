import { CONFIG } from "./config.js";

export class AnalysisError extends Error {
  constructor(kind, message, detail = "") {
    super(message);
    this.name = "AnalysisError";
    this.kind = kind;
    this.detail = detail;
  }
}

const allowedSources = new Set(["sms", "whatsapp", "email", "web_ad", "other"]);
const levels = new Set(["low", "medium", "high", "inconclusive"]);

export function createPayload(message, url, source) {
  if (typeof message !== "string" || typeof url !== "string") {
    throw new AnalysisError("input", "تحقق من المدخلات", "يجب أن يكون النص والرابط قيمًا نصية.");
  }
  if (!message.trim() && !url.trim()) {
    throw new AnalysisError("input", "أضف محتوى للفحص", "اكتب نص الرسالة أو أضف رابطًا منفصلًا. يكفي أحدهما.");
  }
  if (message.length > CONFIG.maxMessageLength || url.length > CONFIG.maxUrlLength) {
    throw new AnalysisError("input", "المحتوى أطول من الحد المتاح", "الحد المبدئي للنص 10,000 حرف وللرابط 2,048 حرفًا.");
  }
  if (source && !allowedSources.has(source)) {
    throw new AnalysisError("input", "تحقق من مصدر الرسالة", "اختر أحد المصادر المتاحة أو اتركه دون تحديد.");
  }
  return {
    message_text: message.trim() ? message : null,
    url: url.trim() ? url : null,
    source: source || null
  };
}

export function validateResponse(data) {
  const fail = () => {
    throw new AnalysisError("contract", "تعذر قراءة تقرير التحليل", "الاستجابة لا تطابق التنسيق المتفق عليه. لم نُنشئ نتيجة بديلة.");
  };
  if (!data || typeof data !== "object" || Array.isArray(data)) fail();
  if (!levels.has(data.risk_level) || typeof data.request_id !== "string" || !data.request_id.trim()) fail();
  if (typeof data.summary !== "string") fail();
  for (const key of ["indicators", "url_analysis", "recommendations", "limitations"]) {
    if (!Array.isArray(data[key])) fail();
  }
  for (const entry of data.indicators) {
    if (!entry || typeof entry !== "object") fail();
    for (const key of ["category", "evidence", "source", "severity", "description"]) {
      if (typeof entry[key] !== "string") fail();
    }
    if (!["text", "url", "ml_model"].includes(entry.source)) fail();
  }
  if (!data.recommendations.every(item => typeof item === "string")) fail();
  if (!data.limitations.every(item => typeof item === "string")) fail();
  return data;
}

const errors = {
  400: ["راجع المدخلات", "تعذر قبول المدخلات. تحقق من النص أو صيغة الرابط وحاول مجددًا."],
  413: ["المحتوى أطول من الحد المتاح", "قلّل طول الرسالة أو الرابط ثم أعد المحاولة."],
  422: ["تعذر قبول صيغة الطلب", "لم تستطع الخدمة قراءة الطلب. تحقق من إعدادات ربط الواجهة."],
  429: ["طلبات كثيرة خلال وقت قصير", "انتظر قليلًا قبل إرسال طلب آخر."],
  500: ["تعذر إكمال التحليل", "حدث خطأ في خدمة التحليل. حاول لاحقًا."]
};

export async function requestAnalysis(payload, externalSignal) {
  const controller = new AbortController();
  let timedOut = false;
  const abort = () => controller.abort();
  if (externalSignal?.aborted) controller.abort();
  externalSignal?.addEventListener("abort", abort, { once: true });
  const timeout = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, CONFIG.timeoutMs);
  try {
    const response = await fetch(CONFIG.apiBaseUrl + CONFIG.endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      cache: "no-store",
      credentials: "same-origin",
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    if (!response.ok) {
      if ([404, 405, 502, 503, 504].includes(response.status)) {
        throw new AnalysisError("unavailable", "خدمة التحليل غير متاحة حاليًا", "شغّل ملف run_windows.bat ثم افتح http://127.0.0.1:8000. يمكنك تجربة التصميم باستخدام الأمثلة التوضيحية.");
      }
      const entry = errors[response.status] || ["تعذر إكمال الطلب", "حاول مجددًا بعد قليل."];
      throw new AnalysisError("http", entry[0], entry[1]);
    }
    if (!(response.headers.get("content-type") || "").includes("application/json")) {
      throw new AnalysisError("unavailable", "لم تصل استجابة من خدمة التحليل", "تأكد من تشغيل الخادم وضبط عنوان API. لم تُستبدل النتيجة بعرض تجريبي.");
    }
    let data;
    try {
      data = await response.json();
    } catch {
      throw new AnalysisError("contract", "تعذر قراءة تقرير التحليل", "الاستجابة ليست JSON صالحًا. حاول لاحقًا.");
    }
    return validateResponse(data);
  } catch (error) {
    if (error instanceof AnalysisError) throw error;
    if (externalSignal?.aborted) throw new AnalysisError("cancelled", "تم إلغاء الطلب");
    if (timedOut) throw new AnalysisError("network", "استغرق الاتصال وقتًا طويلًا", "لم تصل نتيجة خلال المهلة المحددة. حاول مجددًا بعد التحقق من الخدمة.");
    throw new AnalysisError("network", "تعذر الاتصال بخدمة التحليل", "تحقق من اتصالك وإعدادات الخادم، أو استخدم الأمثلة التوضيحية لتجربة الواجهة.");
  } finally {
    clearTimeout(timeout);
    externalSignal?.removeEventListener("abort", abort);
  }
}

// Translate backend signal codes for display. Unknown codes remain visible.
const urlSignalLabels = {
  unparseable_url: "تنسيق الرابط غير واضح أو غير مكتمل.",
  ip_literal_host: "عنوان IP رقمي بدل اسم نطاق.",
  shortened_url: "رابط مختصر يخفي الوجهة الفعلية.",
  uncommon_or_risky_tld: "امتداد نطاق غير معتاد للجهات الرسمية.",
  off_platform_messaging_link: "رابط ينقل إلى محادثة خارجية.",
  many_subdomains: "تعدد النطاقات الفرعية قد يربك قراءة العنوان.",
  at_symbol_in_url: "وجود الرمز @ قد يخفي النطاق الحقيقي.",
  punycode_idn_domain: "النطاق يستخدم ترميز Punycode.",
  long_or_encoded_url: "الرابط طويل أو يتضمن محارف مشفّرة.",
  brand_keyword_in_suspicious_domain: "اسم علامة معروفة داخل نطاق ذي خصائص مريبة."
};

// Display only: no URL is fetched or converted to a clickable link.
// Accept real FastAPI fields and the older fixed-demo aliases.
export function toUrlViewModel(item) {
  if (typeof item === "string") {
    return { hostname: "", value: item, findings: [] };
  }
  if (!item || typeof item !== "object") {
    return { hostname: "", value: "", findings: [] };
  }
  const str = (...values) => values.find(value => typeof value === "string") || "";
  const rawFindings = Array.isArray(item.findings) ? item.findings : Array.isArray(item.indicators) ? item.indicators : [];
  const signals = Array.isArray(item.signals) ? item.signals.filter(value => typeof value === "string").map(value => urlSignalLabels[value] || value) : [];
  const notes = Array.isArray(item.notes) ? item.notes.filter(value => typeof value === "string") : [];
  return {
    hostname: str(item.hostname, item.host, item.domain),
    value: str(item.url_defanged, item.display_url, item.url, item.original_url),
    findings: [...new Set([
      ...rawFindings.map(value => typeof value === "string" ? value : str(value?.description, value?.evidence)).filter(Boolean),
      ...signals,
      ...notes
    ])]
  };
}
