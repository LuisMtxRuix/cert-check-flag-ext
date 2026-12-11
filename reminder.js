const params = new URLSearchParams(location.search);

function renderReminder({ tone, heading, message }) {
  const allowedTones = ["ok", "warning", "urgent", "error"];
  const reminderTone = allowedTones.includes(tone) ? tone : "error";
  document.getElementById("summary").dataset.tone = reminderTone;
  document.getElementById("icon").src = `icons/certificate-${reminderTone}.png`;
  document.getElementById("heading").textContent = heading || "Sin resultados";
  document.getElementById("message").textContent = message || "";
}

renderReminder({
  tone: params.get("tone"),
  heading: params.get("heading"),
  message: params.get("message")
});

document.getElementById("closeReminder").addEventListener("click", () => window.close());
