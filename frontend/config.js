// FastAPI serves this UI and /api/v1/analyze from one origin.
// Leave apiBaseUrl empty for the included local setup; no CORS changes needed.
export const CONFIG = Object.freeze({
  apiBaseUrl: "",
  endpoint: "/api/v1/analyze",
  timeoutMs: 12000,
  maxMessageLength: 10000,
  maxUrlLength: 2048
});
