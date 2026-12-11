document.getElementById("openFlagBtn").addEventListener("click", async () => {
  const statusEl = document.getElementById("status");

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
});

document.getElementById("dismissSetupBtn").addEventListener("click", async () => {
  await chrome.storage.local.set({ setupNoticeDismissed: true });
  window.close();
});

const authorizeDomainsButton = document.getElementById("authorizeDomainsBtn");
const domainSetupStatus = document.getElementById("domainSetupStatus");
let domainsToAuthorize = [];

async function refreshDomainPermissions() {
  authorizeDomainsButton.disabled = true;
  domainsToAuthorize = [];
  const domains = await loadConfiguredDomains();
  const pending = await Promise.all(domains.map(async (domain) => {
    const origin = certificateHostPermission(domain);
    return (await chrome.permissions.contains({ origins: [origin] })) ? null : origin;
  }));
  domainsToAuthorize = pending.filter(Boolean);
  authorizeDomainsButton.disabled = domainsToAuthorize.length === 0;
  domainSetupStatus.textContent = domainsToAuthorize.length
    ? "Por autorizar: " + domainsToAuthorize.map((origin) => new URL(origin).hostname).join(", ")
    : "Todos los dominios configurados tienen permiso. Abre el panel y pulsa Actualizar.";
}

authorizeDomainsButton.addEventListener("click", async () => {
  authorizeDomainsButton.disabled = true;
  try {
    if (!(await chrome.permissions.request({ origins: domainsToAuthorize }))) {
      domainSetupStatus.textContent = "El permiso no se concedió. Puedes volver a intentarlo.";
      authorizeDomainsButton.disabled = false;
      return;
    }
    await refreshDomainPermissions();
  } catch (error) {
    domainSetupStatus.textContent = error.message;
    authorizeDomainsButton.disabled = domainsToAuthorize.length === 0;
  }
});

refreshDomainPermissions().catch((error) => {
  domainSetupStatus.textContent = error.message;
});
