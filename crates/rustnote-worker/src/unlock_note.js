const form = document.getElementById("unlock");
const status = document.getElementById("status");
const button = form.querySelector("button");

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (button.disabled) return;
  button.disabled = true;
  status.textContent = "Checking…";
  try {
    const response = await fetch(form.action, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: form.elements.namedItem("password").value }),
    });
    if (response.ok) {
      location.reload();
      return;
    }
    status.textContent = response.status === 429
      ? "Too many attempts. Try again in a minute."
      : "Could not open this note.";
  } catch {
    status.textContent = "Connection unavailable. Try again.";
  } finally {
    button.disabled = false;
  }
});
