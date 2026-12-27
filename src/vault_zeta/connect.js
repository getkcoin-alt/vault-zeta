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

const revokeDialog = document.querySelector("#revoke-dialog");
if (revokeDialog) {
  const confirm = document.querySelector("#confirm-revoke");
  const cancel = document.querySelector("#cancel");
  const error = document.querySelector("#revoke-error");
  let selected;
  for (const button of document.querySelectorAll("[data-confirm]")) {
    button.addEventListener("click", () => {
      selected = button.dataset.confirm;
      const row = button.closest("tr");
      document.querySelector("#revoke-target").textContent = [
        row.querySelector("strong"), row.querySelector("small"), row.querySelector("td")
      ].map(element => element.innerText.replaceAll("\n", " · ")).join(" / ");
      document.querySelector("#revoke-impact").textContent = button.dataset.impact;
      error.textContent = "";
      revokeDialog.showModal();
    });
  }
  cancel.addEventListener("click", () => revokeDialog.close());
  revokeDialog.addEventListener("cancel", event => { if (confirm.disabled) event.preventDefault(); });
  confirm.addEventListener("click", async () => {
    confirm.disabled = cancel.disabled = true;
    try {
      const response = await fetch("/dashboard/agents/revoke", {
        method: "POST", credentials: "same-origin", referrerPolicy: "same-origin",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ confirm: selected }),
      });
      if (!response.ok || !(await response.json()).revoked) throw new Error();
      location.reload();
    } catch {
      error.textContent = "Revocation could not be confirmed. Refresh and check the connection.";
      confirm.disabled = cancel.disabled = false;
    }
  });
}

const policyDialog = document.querySelector("#policy-dialog");
if (policyDialog) {
  const field = id => document.getElementById("policy-" + id);
  const save = document.getElementById("save-policy");
  const cancel = document.getElementById("cancel-policy");
  const project = field("project");
  const until = field("until");
  const timeValue = ms => new Date(ms - new Date(ms).getTimezoneOffset() * 60000).toISOString().slice(0, 19);
  let policy;
  let extending;

  function checkProject() {
    const pin = field("actions").querySelector('[value="memory.pin"]');
    if (pin) {
      pin.disabled = !field("actions").querySelector('[value="memory.read"]').checked;
      if (pin.disabled) pin.checked = false;
    }
    const missions = field("actions").querySelector('[value="mission.read"]');
    if (missions && !policy.fixed) {
      missions.disabled = Boolean(project.value);
      if (missions.disabled) missions.checked = false;
    }
  }

  project.addEventListener("input", checkProject);
  field("actions").addEventListener("change", checkProject);
  for (const button of document.querySelectorAll("[data-policy]")) {
    const open = renew => {
      policy = JSON.parse(button.dataset.policy);
      extending = renew;
      field("heading").textContent = renew ? "Extend approval" : "Edit permissions";
      save.textContent = renew ? "Confirm extension" : "Save permissions";
      field("form").querySelector("fieldset").disabled = renew;
      const name = button.closest("tr").querySelector("strong").textContent;
      field("target").textContent = [name, policy.principal, policy.scope].join(" · ");
      field("actions").replaceChildren();
      for (const action of policy.ceiling) {
        const input = document.createElement("input");
        input.type = "checkbox";
        input.value = action;
        input.checked = policy.actions.includes(action);
        const label = document.createElement("label");
        label.append(input, action);
        field("actions").append(label);
      }
      project.value = policy.project || "";
      project.readOnly = renew || Boolean(policy.fixed);
      field("note").textContent = policy.pin ? "memory.pin also permits one exact record outside the project. It requires memory.read." :
        policy.fixed ? "Only the operator can change this project." :
        "Leave blank for all projects. An exact project excludes vault-wide history, entities and missions.";
      if (renew) field("note").textContent = "Only the deadline changes. The consent or credential lifetime still applies.";
      checkProject();
      const now = Date.now();
      const max = Math.min((policy.expires || Infinity) * 1000, now + 365 * 86400000);
      until.min = timeValue((renew ? Math.max(now, policy.until * 1000) : now) + 1000);
      until.max = timeValue(max);
      const initial = renew ? policy.until * 1000 + 7 * 86400000 : policy.until * 1000 || now + 86400000;
      until.value = timeValue(Math.min(initial, max));
      field("error").textContent = "";
      policyDialog.showModal();
    };
    button.addEventListener("click", () => open(false));
    button.closest("tr").querySelector("[data-renew]")?.addEventListener("click", () => open(true));
  }
  cancel.addEventListener("click", () => policyDialog.close());
  policyDialog.addEventListener("cancel", event => { if (save.disabled) event.preventDefault(); });
  field("form").addEventListener("submit", async event => {
    event.preventDefault();
    const actions = Array.from(field("actions").querySelectorAll(":checked"), i => i.value);
    const end = Math.floor(new Date(until.value).getTime() / 1000);
    const body = extending ? {confirm: policy.renew, until: end}
      : {confirm: policy.confirm, actions, project: project.value || null, until: end};
    save.disabled = cancel.disabled = true;
    try {
      const result = await fetch(extending ? "/dashboard/agents/renew" : "/dashboard/agents/permissions", {
        method: "POST", credentials: "same-origin", headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body),
      });
      if (!result.ok || !(await result.json()).saved) throw new Error();
      location.reload();
    } catch {
      field("error").textContent = "Could not confirm changes. Refresh and check the project and expiry.";
      save.disabled = cancel.disabled = false;
    }
  });
}
