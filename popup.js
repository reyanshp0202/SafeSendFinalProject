const urlInput = document.querySelector("#url");
const result = document.querySelector("#result");

document.querySelector("#block").addEventListener("click", async () => {
  const value = urlInput.value.trim();
  if (!/^https?:\/\//i.test(value)) {
    result.textContent = "Enter a full URL starting with https://";
    return;
  }

  try {
    const response = await chrome.runtime.sendMessage({ type: "block-domain", url: value });
    result.textContent = response?.ok
      ? "Blocked. Open the URL in a new tab to test it."
      : `Could not block: ${response?.error || "unknown error"}`;
  } catch (error) {
    result.textContent = `Could not block: ${error.message}`;
  }
});
