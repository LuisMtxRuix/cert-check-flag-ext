importScripts("x509.js", "certificate-status.js");

const ALARM_NAME = "daily-tls-check";
const REVIEW_NOTIFICATION_ID = "certificate-review-status";
const REVIEW_NOTIFICATION_TITLE = "Estatus de certificados revisados";
const OLD_REMINDER_ID = "daily-certificate-review-reminder";
const DAILY_INTERVAL_MINUTES = 1440;
const LAST_DAILY_REMINDER_KEY = "lastDailyCertificateReminderDay";
let reviewInProgress;
let reminderInProgress;

const CERTIFICATE_REQUEST_TIMEOUT_MS = 12000;
const pendingCertificateRequests = new Map();
const DOMAIN_REQUEST_FILTER = { urls: ["https://*/*"] };
const TLS_STATE_MESSAGES = new Map([
  ["secure", ""],
  ["insecure", "Chromium indicó que la conexión no era segura."],
  ["broken", "Chromium indicó que la conexión TLS falló."]
]);

function findPendingCertificateRequest(details) {
  if (details.method !== "HEAD") return null;
  if (details.initiator && details.initiator !== "chrome-extension://" + chrome.runtime.id) {
    return null;
  }

  let requestUrl;
  try {
    requestUrl = new URL(details.url);
  } catch {
    return null;
  }

  const requestToken = requestUrl.searchParams.get("__tls_certificate_check");
  const pending = requestToken && pendingCertificateRequests.get(requestToken);
  if (!pending || requestUrl.origin !== "https://" + pending.domain || requestUrl.pathname !== "/") {
    return null;
  }

  return { requestToken, pending };
}

function recordCertificateHeaders(details) {
  const match = findPendingCertificateRequest(details);
  if (match) match.pending.headersReceived = true;
}

function receiveCertificateHeaders(details) {
  const match = findPendingCertificateRequest(details);
  if (!match) return;
  const { pending } = match;

  const leafCertificate = details.securityInfo?.certificates?.[0]?.rawDER;
  if (!leafCertificate) {
    pending.reject(new Error("Chrome no expuso los datos del certificado TLS."));
    return;
  }

  try {
    pending.resolve({
      ...parseX509Certificate(leafCertificate),
      tlsState: details.securityInfo.state
    });
  } catch (error) {
    pending.reject(new Error(`No se pudo interpretar el certificado: ${error.message}`));
  }
}

function registerCertificateListeners() {
  const headers = chrome.webRequest.onHeadersReceived;
  try {
    if (!headers.hasListener(recordCertificateHeaders)) {
      headers.addListener(recordCertificateHeaders, DOMAIN_REQUEST_FILTER);
    }
    if (!headers.hasListener(receiveCertificateHeaders)) {
      headers.addListener(receiveCertificateHeaders, DOMAIN_REQUEST_FILTER, ["securityInfoRawDer"]);
    }
  } catch (error) {
    // Chromium can reject registration until the extension has host access.
    console.warn("WebRequest SecurityInfo no está disponible:", error);
  }
}

registerCertificateListeners();

chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === "install") {
    chrome.tabs.create({ url: chrome.runtime.getURL("setup.html") });
  }

  scheduleDailyCheck(DAILY_INTERVAL_MINUTES).catch(console.warn);
  Promise.all([
    chrome.alarms.clear(OLD_REMINDER_ID),
    chrome.notifications.clear(OLD_REMINDER_ID)
  ]).catch(console.warn);
  showDailyReminder().catch(console.warn);
});

chrome.runtime.onStartup.addListener(() => {
  scheduleDailyCheck(1).catch(console.warn);
  showDailyReminder().catch(console.warn);
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_NAME) {
    showDailyReminder().catch(console.warn);
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "CHECK_ALL_DOMAINS") {
    reviewAndNotify()
      .then((results) => sendResponse({ ok: true, results }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "CHECK_CUSTOM_DOMAIN") {
    if (sender.url !== chrome.runtime.getURL("popup.html")) return;
    checkCustomDomain(message.domain)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
});

async function scheduleDailyCheck(firstDelayInMinutes) {
  if (await chrome.alarms.get(ALARM_NAME)) return;
  await chrome.alarms.create(ALARM_NAME, {
    delayInMinutes: firstDelayInMinutes,
    periodInMinutes: DAILY_INTERVAL_MINUTES
  });
}

function requestCertificate(domain) {
  registerCertificateListeners();
  const requestToken = crypto.randomUUID();
  const controller = new AbortController();
  let resolveCertificate;
  let rejectCertificate;

  const certificatePromise = new Promise((resolve, reject) => {
    resolveCertificate = resolve;
    rejectCertificate = reject;
  });

  const timeoutId = setTimeout(() => {
    const headersReceived = pendingCertificateRequests.get(requestToken)?.headersReceived;
    const message = headersReceived
      ? "Chrome recibió respuesta HTTPS pero no entregó el certificado. Activa WebRequest SecurityInfo en chrome://flags/#web-request-security-info y reinicia Chrome."
      : "Tiempo de espera agotado al consultar el host. Verifica la red o la VPN.";
    rejectCertificate(new Error(message));
    controller.abort();
  }, CERTIFICATE_REQUEST_TIMEOUT_MS);

  pendingCertificateRequests.set(requestToken, {
    domain,
    resolve: resolveCertificate,
    reject: rejectCertificate
  });

  const requestUrl = new URL(`https://${domain}/`);
  requestUrl.searchParams.set("__tls_certificate_check", requestToken);

  fetch(requestUrl, {
    method: "HEAD",
    cache: "no-store",
    credentials: "omit",
    redirect: "manual",
    signal: controller.signal
  }).catch((error) => {
    rejectCertificate(
      new Error(
        `No se pudo establecer la conexión HTTPS; revisa la red, la VPN y la validez del certificado. (${error.message})`
      )
    );
  });

  return certificatePromise.finally(() => {
    clearTimeout(timeoutId);
    pendingCertificateRequests.delete(requestToken);
    controller.abort();
  });
}

async function checkSingleDomain(domain) {
  const checkedAt = new Date().toISOString();

  try {
    const certificate = await requestCertificate(domain);
    const expiresAtMs = Date.parse(certificate.expiresAt);
    const tlsAuthorizationError = TLS_STATE_MESSAGES.get(certificate.tlsState);

    return {
      domain,
      issuer: certificate.issuer,
      validFrom: certificate.validFrom,
      expiresAt: certificate.expiresAt,
      daysLeft: Math.ceil((expiresAtMs - Date.now()) / CERTIFICATE_DAY_MS),
      tlsAuthorized: tlsAuthorizationError === undefined ? null : tlsAuthorizationError === "",
      tlsAuthorizationError: tlsAuthorizationError || "",
      checkedAt
    };
  } catch (error) {
    return {
      domain,
      error: error.message || "No se pudo consultar el certificado TLS.",
      checkedAt
    };
  }
}

function checkAllDomains() {
  if (!reviewInProgress) {
    reviewInProgress = runCertificateReview().finally(() => {
      reviewInProgress = undefined;
    });
  }

  return reviewInProgress;
}

async function checkCustomDomain(value) {
  const domain = normalizeCertificateDomain(value);
  const origins = [certificateHostPermission(domain)];
  // Request permission before any asynchronous work so Chromium keeps the click's user gesture.
  if (!(await chrome.permissions.request({ origins }))) {
    throw new Error("Autoriza el acceso a " + domain + " para consultar su certificado.");
  }

  const result = await checkSingleDomain(domain);
  await chrome.storage.session.set({ lastManualLookup: result });

  await revealManualLookup().catch((error) => {
    console.warn("No se pudo volver a abrir el panel de la consulta TLS:", error);
  });
  return result;
}

async function revealManualLookup() {
  const popups = await chrome.runtime.getContexts({ contextTypes: ["POPUP"] });
  if (popups.length > 0) return;

  try {
    await chrome.action.openPopup();
  } catch {
    await chrome.windows.create({
      url: chrome.runtime.getURL("popup.html"),
      type: "popup",
      focused: true,
      width: 370,
      height: 480
    });
  }
}

async function runCertificateReview() {
  const domains = await loadConfiguredDomains();
  const results = await Promise.all(domains.map(async (domain) => {
    const origins = [certificateHostPermission(domain)];
    if (!(await chrome.permissions.contains({ origins }))) {
      return {
        domain,
        error: "Concede acceso desde Configurar dominios en el panel de la extensión.",
        checkedAt: new Date().toISOString()
      };
    }
    return checkSingleDomain(domain);
  }));
  return storeReviewResults(results);
}

async function storeReviewResults(results) {
  const now = Date.now();
  const ordered = sortCertificatesByUrgency(results, now);

  await chrome.storage.local.set({
    lastCheckAll: ordered,
    lastUpdatedAt: new Date(now).toISOString()
  });

  return ordered;
}

async function reviewAndNotify() {
  const results = await checkAllDomains();
  const summary = summarizeCertificateReview(results, Date.now());
  try {
    await notifyCertificateReview(summary);
  } catch (error) {
    console.warn("No se pudo mostrar la notificación de certificados TLS:", error);
  }

  return results;
}

function localDayKey(date = new Date()) {
  return [date.getFullYear(), date.getMonth() + 1, date.getDate()].join("-");
}

function showDailyReminder() {
  if (!reminderInProgress) {
    reminderInProgress = deliverDailyReminder().finally(() => {
      reminderInProgress = undefined;
    });
  }
  return reminderInProgress;
}

async function deliverDailyReminder() {
  const stored = await chrome.storage.local.get(LAST_DAILY_REMINDER_KEY);
  if (stored[LAST_DAILY_REMINDER_KEY] === localDayKey()) return;

  const results = await checkAllDomains();
  const summary = summarizeCertificateReview(results, Date.now());
  const reminderDay = localDayKey();
  try {
    await openReminderWindow(summary);
  } catch (error) {
    console.warn("No se pudo abrir el recordatorio diario TLS:", error);
    await notifyCertificateReview(summary);
  }

  await chrome.storage.local.set({ [LAST_DAILY_REMINDER_KEY]: reminderDay });
}

function openReminderWindow(summary) {
  const url = new URL(chrome.runtime.getURL("reminder.html"));
  url.searchParams.set("tone", summary.tone);
  url.searchParams.set("heading", summary.heading);
  url.searchParams.set("message", summary.message);

  return chrome.windows.create({
    url: url.href,
    type: "popup",
    focused: true,
    width: 420,
    height: 300
  });
}

function notifyCertificateReview(summary) {
  return chrome.notifications.create(REVIEW_NOTIFICATION_ID, {
    type: "basic",
    iconUrl: chrome.runtime.getURL(`icons/certificate-${summary.tone}.png`),
    title: REVIEW_NOTIFICATION_TITLE,
    message: `${summary.heading}. ${summary.message}`
  });
}
