// VaultKeeper - minimal progressive enhancement (served as a file: no inline scripts).
// The pages work without JavaScript; this only adds show/hide and copy buttons.
"use strict";

document.addEventListener("DOMContentLoaded", () => {
  // <button data-toggle-password="field-id">: show or hide a password field.
  document.querySelectorAll("[data-toggle-password]").forEach((button) => {
    button.addEventListener("click", () => {
      const field = document.getElementById(button.dataset.togglePassword);
      if (!field) return;
      const show = field.type === "password";
      field.type = show ? "text" : "password";
      button.textContent = show ? "Hide" : "Show";
    });
  });

  // <button data-copy-from="element-id">: copy a value to the clipboard.
  document.querySelectorAll("[data-copy-from]").forEach((button) => {
    button.addEventListener("click", async () => {
      const source = document.getElementById(button.dataset.copyFrom);
      if (!source || !navigator.clipboard) return;
      const value = "value" in source ? source.value : source.textContent;
      await navigator.clipboard.writeText(value.trim());
      const label = button.textContent;
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = label; }, 1500);
    });
  });

  // <form data-confirm="message">: ask before destructive actions.
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
  });
});
