/**
 * Diraei — Arabic Phishing Shield (درعي — درع التصيد العربي)
 * Frontend API Integration Helper (v1.3)
 * Security rule (Arch v0.3): Always render API text using textContent (never innerHTML)
 * and never turn url_defanged into clickable <a href> elements.
 */

const DIRAEI_API_BASE = "http://127.0.0.1:8000";

async function analyzeWithDiraei({ messageText = null, url = null, source = null }) {
  const response = await fetch(`${DIRAEI_API_BASE}/api/v1/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      message_text: messageText && messageText.trim() ? messageText.trim() : null,
      url: url && url.trim() ? url.trim() : null,
      source: source || null,
    }),
  });

  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || "تعذر إتمام التحليل حاليًا.");
  }
  return data;
}

function renderDiraeiResultSafe(containerEl, result) {
  containerEl.textContent = "";

  const badge = document.createElement("div");
  badge.className = `risk-badge risk-${result.risk_level}`;
  badge.textContent = `مستوى الخطورة: ${result.risk_level_ar}`;
  containerEl.appendChild(badge);

  const summaryP = document.createElement("p");
  summaryP.textContent = result.summary;
  containerEl.appendChild(summaryP);

  if (result.indicators && result.indicators.length > 0) {
    const ul = document.createElement("ul");
    for (const ind of result.indicators) {
      const li = document.createElement("li");
      li.textContent = `${ind.description} — الدليل: «${ind.evidence}» (المصدر: ${ind.source})`;
      ul.appendChild(li);
    }
    containerEl.appendChild(ul);
  }

  if (result.url_analysis && result.url_analysis.length > 0) {
    for (const u of result.url_analysis) {
      const p = document.createElement("p");
      p.textContent = `الرابط (غير قابل للنقر ولم يتم فتحه): ${u.url_defanged}`;
      containerEl.appendChild(p);
    }
  }
}
