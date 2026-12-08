const copyStatus = document.querySelector("#copy-status");
const dialog = document.querySelector("#copy-dialog");
const fallback = document.querySelector("#copy-text");
const labels = { token: "Bearer token", header: "Header value" };

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    copyStatus.textContent = label + " copied.";
  } catch {
    fallback.value = text;
    dialog.showModal();
    fallback.focus();
    fallback.select();
  }
}

if (copyStatus && dialog && fallback) {
  dialog.addEventListener("close", () => { fallback.value = ""; });
  for (const button of document.querySelectorAll("[data-copy-url]")) {
    button.addEventListener("click", () => {
      const url = document.getElementById(button.dataset.copyUrl);
      copyText(url.textContent, url.id === "oauth-url" ? "OAuth URL" : "MCP URL");
    });
  }
  for (const button of document.querySelectorAll("[data-prompt]")) {
    button.addEventListener("click", () => {
      const prompt = document.getElementById("prompt-" + button.dataset.prompt);
      copyText(prompt.content.textContent, "Setup prompt");
    });
  }
  for (const button of document.querySelectorAll("[data-client]")) {
    button.addEventListener("click", async () => {
      button.disabled = true;
      copyStatus.textContent = "";
      try {
        const response = await fetch("/dashboard/connect/copy", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ client: button.dataset.client }),
        });
        if (!response.ok) throw new Error("Copy request failed");
        const result = await response.json();
        await copyText(result.text, labels[button.dataset.client] ?? "Configuration");
      } catch {
        copyStatus.textContent = "Could not copy the connection details. Reload and try again.";
      } finally {
        button.disabled = false;
      }
    });
  }
}
