function formatExpiryStatus(state, remainingMs) {
  if (state === "untrusted") return "Sin validar por TLS";
  if (state === "expired") return "Caducado";
  if (remainingMs < CERTIFICATE_DAY_MS) return "Vence en menos de 24 horas";

  const days = Math.ceil(remainingMs / CERTIFICATE_DAY_MS);
  if (state === "warning" && days === CERTIFICATE_WARNING_DAYS) {
    return `Vence en menos de ${days} días`;
  }
  return days === 1 ? "Falta 1 día" : `Faltan ${days} días`;
}

function formatItem(item, now) {
  const state = getCertificateStatus(item, now);
  const cssClass = CERTIFICATE_STATES[state].tone;
  const domain = escapeHtml(item.domain);

  if (state === "unavailable") {
    return [
      '<div class="card ' + cssClass + '">',
      '<div class="domain">' + domain + "</div>",
      '<div class="meta">Sin consultar. ' + escapeHtml(item.error || "Faltan datos del certificado o del estado TLS. Vuelve a consultar.") + "</div>",
      "</div>"
    ].join("");
  }

  const expiry = new Date(item.expiresAt);
  const expiryText = expiry.toLocaleDateString("es-MX");
  const statusText = formatExpiryStatus(state, expiry.getTime() - now);
  const expiryLabel = state === "untrusted" ? "Fecha observada" : "Caduca";
  const tlsWarning = state === "untrusted" && item.tlsAuthorizationError
    ? '<div class="tls-warning">' + escapeHtml(item.tlsAuthorizationError) + "</div>"
    : "";

  return [
    '<div class="card ' + cssClass + '">',
    '<div class="domain">' + domain + "</div>",
    '<div class="meta"><strong>' + statusText + "</strong> · " + expiryLabel + ": " + expiryText + "</div>",
    tlsWarning,
    "</div>"
  ].join("");
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => {
    const entities = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;"
    };
    return entities[character];
  });
}

async function openFlagSettings(statusEl) {
  try {
    await chrome.tabs.create({
      url: "chrome://flags/#web-request-security-info",
      active: true
    });
    window.close();
  } catch {
    statusEl.textContent =
      "Chrome no abrió la página. Escribe chrome://flags/#web-request-security-info en la barra de direcciones.";
  }
}

async function initializeSetupNotice() {
  const { setupNoticeDismissed = false } = await chrome.storage.local.get(
    "setupNoticeDismissed"
  );
  document.getElementById("setupNotice").hidden = setupNoticeDismissed;
}

async function renderList() {
  const listEl = document.getElementById("list");
  const updatedEl = document.getElementById("updatedAt");
  const summaryEl = document.getElementById("reviewSummary");
  const { lastCheckAll, lastUpdatedAt } = await chrome.storage.local.get([
    "lastCheckAll",
    "lastUpdatedAt"
  ]);

  if (!Array.isArray(lastCheckAll) || lastCheckAll.length === 0) {
    summaryEl.hidden = true;
    listEl.textContent = "Aún no hay consultas registradas.";
    return;
  }

  const now = Date.now();
  const summary = summarizeCertificateReview(lastCheckAll, now);
  summaryEl.className = "card review-summary " + summary.tone;
  document.getElementById("reviewHeading").textContent = summary.heading;
  document.getElementById("reviewMessage").textContent = summary.message;
  summaryEl.hidden = false;

  const ordered = sortCertificatesByUrgency(lastCheckAll, now);
  listEl.innerHTML = ordered.map((item) => formatItem(item, now)).join("");

  if (lastUpdatedAt) {
    updatedEl.textContent =
      "Última revisión: " + new Date(lastUpdatedAt).toLocaleString("es-MX");
  }
}

document.getElementById("refreshBtn").addEventListener("click", async () => {
  const button = document.getElementById("refreshBtn");
  button.disabled = true;
  button.textContent = "...";

  try {
    const response = await chrome.runtime.sendMessage({
      type: "CHECK_ALL_DOMAINS"
    });
    if (!response?.ok) {
      throw new Error(response?.error || "No se pudo completar la revisión.");
    }
    await renderList();
  } catch (error) {
    document.getElementById("reviewSummary").hidden = true;
    document.getElementById("list").textContent =
      "No se pudo actualizar: " + error.message;
  } finally {
    button.disabled = false;
    button.textContent = "Actualizar";
  }
});

const lookupInput = document.getElementById("lookupDomain");
const lookupButton = document.getElementById("lookupBtn");
const lookupResult = document.getElementById("manualResult");

function renderManualLookup(result) {
  if (!lookupInput.value) lookupInput.value = result.domain;
  lookupResult.innerHTML = formatItem(result, Date.now());
}

document.getElementById("manualLookupForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (lookupButton.disabled) return;

  lookupButton.disabled = true;
  lookupInput.readOnly = true;
  try {
    const domain = normalizeCertificateDomain(lookupInput.value);
    lookupResult.textContent = "Consultando " + domain + "…";

    const response = await chrome.runtime.sendMessage({ type: "CHECK_CUSTOM_DOMAIN", domain });
    if (!response?.ok) {
      throw new Error(response?.error || "No se pudo completar la consulta.");
    }
    renderManualLookup(response.result);
  } catch (error) {
    lookupResult.textContent = error.message;
  } finally {
    lookupInput.readOnly = false;
    lookupButton.disabled = false;
  }
});

chrome.storage.session.onChanged.addListener(({ lastManualLookup }) => {
  if (!lookupButton.disabled && lastManualLookup?.newValue) {
    renderManualLookup(lastManualLookup.newValue);
  }
});

chrome.storage.session.get("lastManualLookup").then(({ lastManualLookup }) => {
  if (lastManualLookup && !lookupButton.disabled && !lookupResult.textContent) {
    renderManualLookup(lastManualLookup);
  }
}).catch(console.warn);

document.getElementById("configureDomainsBtn").addEventListener("click", async () => {
  try {
    await chrome.tabs.create({ url: chrome.runtime.getURL("setup.html#domainSetupHeading") });
    window.close();
  } catch (error) {
    document.getElementById("manualResult").textContent = error.message;
  }
});

document.getElementById("openFlagBtn").addEventListener("click", () => {
  openFlagSettings(document.getElementById("flagStatus"));
});

document.getElementById("dismissSetupBtn").addEventListener("click", async () => {
  await chrome.storage.local.set({ setupNoticeDismissed: true });
  document.getElementById("setupNotice").hidden = true;
});

initializeSetupNotice();
renderList();
