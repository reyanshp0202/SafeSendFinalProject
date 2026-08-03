function sendToSafeSendExtension(type, detail) {
  if (!detail || typeof detail.url !== "string") return;
  chrome.runtime.sendMessage({ type, url: detail.url })
    .then((result) => {
      window.dispatchEvent(new CustomEvent("safesend:extension-rule-result", {
        detail: { type, ok: result?.ok === true, error: result?.error || "" }
      }));
    })
    .catch((error) => {
      window.dispatchEvent(new CustomEvent("safesend:extension-rule-result", {
        detail: { type, ok: false, error: error.message }
      }));
    });
}

document.documentElement.dataset.safesendExtension = "connected";
window.addEventListener("DOMContentLoaded", () => {
  window.dispatchEvent(new CustomEvent("safesend:extension-ready"));
});

window.addEventListener("safesend:block-link", (event) => {
  sendToSafeSendExtension("block-domain", event.detail);
});

window.addEventListener("safesend:unblock-link", (event) => {
  sendToSafeSendExtension("unblock-domain", event.detail);
});
