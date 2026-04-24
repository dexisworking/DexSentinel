const DEXSENTINEL_SESSION_STORAGE_KEY = "dexsentinel.session";

function buildFallbackSessionId() {
  return `ds-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

export function getDexSentinelSessionId() {
  if (typeof window === "undefined") return "";

  try {
    const existing = window.sessionStorage.getItem(DEXSENTINEL_SESSION_STORAGE_KEY);
    if (existing) return existing;

    const next =
      typeof window.crypto?.randomUUID === "function"
        ? window.crypto.randomUUID()
        : buildFallbackSessionId();

    window.sessionStorage.setItem(DEXSENTINEL_SESSION_STORAGE_KEY, next);
    return next;
  } catch {
    return buildFallbackSessionId();
  }
}
