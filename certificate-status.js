const CERTIFICATE_DAY_MS = 24 * 60 * 60 * 1000;
const CERTIFICATE_URGENT_DAYS = 14;
const CERTIFICATE_WARNING_DAYS = 30;

function normalizeCertificateDomain(value) {
  const invalidDomain = "Escribe un dominio como ejemplo.com o https://ejemplo.com.";
  if (typeof value !== "string") throw new Error(invalidDomain);

  const host = value.trim().replace(/^https:\/\//i, "").replace(/\/$/, "");
  if (!host || /[\s:/\\@?#%*]/.test(host)) throw new Error(invalidDomain);

  let domain;
  try {
    domain = new URL("https://" + host).hostname.replace(/\.$/, "");
  } catch {
    throw new Error(invalidDomain);
  }

  const labels = domain.split(".");
  if (domain.length > 253 || labels.length < 2 || /^\d+$/.test(labels.at(-1)) ||
      !labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new Error(invalidDomain);
  }

  return domain;
}

function certificateHostPermission(domain) {
  return "https://" + domain + "/*";
}

async function loadConfiguredDomains() {
  let domains;
  try {
    const response = await fetch(chrome.runtime.getURL("dominios.json"), { cache: "no-store" });
    if (!response.ok) throw new Error();
    domains = await response.json();
  } catch {
    throw new Error("No se pudo leer dominios.json. Comprueba que sea un archivo JSON válido.");
  }

  if (!Array.isArray(domains) || domains.length === 0) {
    throw new Error("dominios.json debe contener una lista con al menos un dominio.");
  }

  const normalized = domains.map((value, index) => {
    try {
      return normalizeCertificateDomain(value);
    } catch {
      throw new Error("El dominio en la posición " + (index + 1) + " de dominios.json no es válido.");
    }
  });
  return [...new Set(normalized)];
}

const CERTIFICATE_STATES = {
  expired: { tone: "urgent", order: 0 },
  urgent: { tone: "urgent", order: 1 },
  untrusted: { tone: "urgent", order: 2 },
  warning: { tone: "warning", order: 3 },
  unavailable: { tone: "error", order: 4 },
  valid: { tone: "ok", order: 5 }
};

function getCertificateStatus(item, now) {
  const remainingMs = Date.parse(item.expiresAt) - now;
  if (item.error || !Number.isFinite(remainingMs) || typeof item.tlsAuthorized !== "boolean") {
    return "unavailable";
  }
  if (!item.tlsAuthorized) return "untrusted";
  if (remainingMs <= 0) return "expired";
  if (remainingMs <= CERTIFICATE_URGENT_DAYS * CERTIFICATE_DAY_MS) return "urgent";
  if (remainingMs < CERTIFICATE_WARNING_DAYS * CERTIFICATE_DAY_MS) return "warning";
  return "valid";
}

function sortCertificatesByUrgency(items, now) {
  return [...items].sort((a, b) => {
    const aState = CERTIFICATE_STATES[getCertificateStatus(a, now)];
    const bState = CERTIFICATE_STATES[getCertificateStatus(b, now)];
    return aState.order - bState.order ||
      Date.parse(a.expiresAt) - Date.parse(b.expiresAt) ||
      a.domain.localeCompare(b.domain);
  });
}

function summarizeCertificateReview(items, now) {
  const counts = {};
  for (const item of items) {
    const state = getCertificateStatus(item, now);
    counts[state] = (counts[state] || 0) + 1;
  }

  if (counts.valid === items.length) {
    return {
      tone: "ok",
      heading: "Todo en orden",
      message: `Los ${items.length} certificados son válidos y tienen al menos ${CERTIFICATE_WARNING_DAYS} días de vigencia.`
    };
  }

  const details = [];
  if (counts.expired) {
    details.push(`${counts.expired} ${counts.expired === 1 ? "caducado" : "caducados"}`);
  }
  if (counts.urgent) {
    const verb = counts.urgent === 1 ? "vence" : "vencen";
    details.push(`${counts.urgent} ${verb} en ${CERTIFICATE_URGENT_DAYS} días o menos`);
  }
  if (counts.untrusted) details.push(`${counts.untrusted} sin validar por TLS`);
  if (counts.warning) {
    const verb = counts.warning === 1 ? "vence" : "vencen";
    details.push(`${counts.warning} ${verb} en menos de ${CERTIFICATE_WARNING_DAYS} días`);
  }
  if (counts.unavailable) details.push(`${counts.unavailable} sin consultar`);

  const message = details.length ? details.join(" · ") + "." : "Sin resultados.";
  if (counts.expired || counts.urgent || counts.untrusted) {
    return { tone: "urgent", heading: "Requiere atención", message };
  }
  if (counts.warning) {
    return { tone: "warning", heading: "Próximo vencimiento", message };
  }
  return { tone: "error", heading: "Revisión incompleta", message };
}
