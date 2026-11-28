const form = document.getElementById("edit");
const status = document.getElementById("status");
const notePath = location.pathname.replace(/\/+$/, "");
const revision = Number(document.body.dataset.revision);
const shareVersion = Number(document.body.dataset.shareVersion);
let dirty = false;
let unavailable = false;
let saving = false;

function accessLost() {
  if (!dirty) {
    location.reload();
    return;
  }
  unavailable = true;
  form.querySelector("button").disabled = true;
  status.textContent = "This link is no longer available. Copy your draft to keep it.";
}

if (form) {
  const title = form.elements.namedItem("title");
  const body = form.elements.namedItem("body");
  const button = form.querySelector("button");

  form.addEventListener("input", () => { dirty = true; });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (unavailable || saving) return;

    saving = true;
    title.readOnly = true;
    body.readOnly = true;
    button.disabled = true;
    status.textContent = "Saving…";
    try {
      const response = await fetch(`${notePath}/note`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: title.value, body: body.value, base_revision: revision }),
      });
      if (response.ok) {
        location.reload();
        return;
      }
      if (response.status === 401 || response.status === 404) {
        accessLost();
      } else {
        status.textContent = response.status === 409
          ? "This note changed. Copy your draft before reloading."
          : "Could not save. Your draft is still here.";
      }
    } catch {
      status.textContent = "Connection unavailable. Your draft is still here.";
    } finally {
      saving = false;
      title.readOnly = false;
      body.readOnly = false;
      button.disabled = unavailable;
    }
  });
}

async function checkForUpdates() {
  if (!document.hidden && !saving && !unavailable) {
    try {
      const response = await fetch(`${notePath}/status`, { cache: "no-store" });
      if (response.status === 401 || response.status === 404) {
        accessLost();
      } else if (response.ok) {
        const current = await response.json();
        if (current.revision !== revision || current.share_version !== shareVersion) {
          if (dirty) {
            status.textContent = "This note changed elsewhere. Copy your draft before reloading.";
          } else {
            location.reload();
          }
        }
      }
    } catch {
      // A disconnected page can retry without losing a draft.
    }
  }
  setTimeout(checkForUpdates, 5000);
}

setTimeout(checkForUpdates, 5000);
