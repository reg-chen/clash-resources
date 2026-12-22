"use strict";
(() => {
  const config = globalThis.__toolkitCredential;
  delete globalThis.__toolkitCredential;
  if (!config) return;
  const invoke = window.__TAURI__.core.invoke;
  document.documentElement.dataset.theme = config.theme;
  const form = document.getElementById("credential-form");
  const cancel = document.getElementById("credential-cancel");
  const submit = document.getElementById("credential-submit");
  document.getElementById("credential-title").textContent = config.title;
  document.getElementById("credential-message").textContent = config.message;
  const fields = document.getElementById("credential-fields");
  const inputs = config.fields.map((field, i) => {
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.id = "credential-field-" + i;
    label.htmlFor = input.id;
    label.textContent = field.label;
    input.type = field.secret ? "password" : "text";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.maxLength = 4096;
    input.required = true;
    fields.append(label, input);
    return input;
  });
  let finished = false;
  const clear = () => inputs.forEach(input => { input.value = ""; });
  const disable = () => { cancel.disabled = submit.disabled = true; inputs.forEach(input => { input.disabled = true; }); };
  const abort = () => {
    if (finished) return;
    finished = true;
    clear();
    disable();
    void invoke("credential_cancel").catch(() => {});
  };
  form.addEventListener("submit", event => {
    event.preventDefault();
    if (finished) return;
    finished = true;
    const values = inputs.map(input => input.value);
    clear();
    disable();
    // The local array falls out of scope after dispatch; do not mutate it while IPC serializes.
    void invoke("credential_submit", { values }).catch(() => invoke("credential_cancel").catch(() => {}));
  });
  cancel.addEventListener("click", abort);
  document.addEventListener("keydown", event => {
    if (event.key === "Escape") { event.preventDefault(); abort(); }
    if ((event.ctrlKey && (event.key === "r" || event.key === "R")) || event.key === "F5") event.preventDefault();
  });
  ["dragover", "drop", "contextmenu"].forEach(name => document.addEventListener(name, event => event.preventDefault()));
  window.addEventListener("pagehide", clear);
  void invoke("credential_ready").then(() => (inputs[0] || cancel).focus()).catch(abort);
})();
