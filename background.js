function domainFor(url) {
  try {
    const hostname = new URL(url).hostname.toLowerCase();
    // Normalize to the base domain so blocking "amazon.com" also covers
    // "www.amazon.com" (and blocking "www.amazon.com" also covers the
    // bare apex), instead of only ever matching the exact typed host.
    return hostname.startsWith("www.") ? hostname.slice(4) : hostname;
  } catch (error) {
    return null;
  }
}

async function getBlockedDomains() {
  const { blockedDomains = {} } = await chrome.storage.local.get("blockedDomains");
  return blockedDomains;
}

async function saveBlockedDomains(blockedDomains) {
  await chrome.storage.local.set({ blockedDomains });
}

function nextRuleId(blockedDomains) {
  const usedIds = new Set(Object.values(blockedDomains));
  for (let id = 1; id <= 5000; id += 1) {
    if (!usedIds.has(id)) return id;
  }
  throw new Error("SafeSend has reached Chrome's dynamic-rule limit.");
}

async function blockDomain(url) {
  const domain = domainFor(url);
  if (!domain) return;

  const blockedDomains = await getBlockedDomains();
  const existingRuleId = blockedDomains[domain];
  const ruleId = existingRuleId || nextRuleId(blockedDomains);
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: existingRuleId ? [existingRuleId] : [],
    addRules: [{
      id: ruleId,
      priority: 1,
      // Redirect straight to our custom page in the network rule itself,
      // instead of blocking the request and separately trying to redirect
      // the tab from a background listener. That two-step approach raced
      // against the service worker waking up from idle, which is why the
      // result used to vary between Chrome's generic block page, a broken
      // "not found" mid-redirect, and (only when the worker woke up fast
      // enough) the custom page. A redirect rule is atomic — one step, no
      // race, so the custom page shows every time.
      action: {
        type: "redirect",
        redirect: { extensionPath: `/blocked.html?domain=${encodeURIComponent(domain)}` }
      },
      condition: {
        // "^" is Chrome's declarativeNetRequest separator placeholder — it
        // matches end-of-URL, "/", "?", ":" (port), etc. A literal "/" only
        // matched URLs with a path, so a bare "https://amazon.com" or a
        // "https://amazon.com?ref=..." request could slip through unblocked.
        urlFilter: `||${domain}^`,
        resourceTypes: ["main_frame"]
      }
    }]
  });
  blockedDomains[domain] = ruleId;
  await saveBlockedDomains(blockedDomains);
}

async function unblockDomain(url) {
  const domain = domainFor(url);
  if (!domain) return;

  const blockedDomains = await getBlockedDomains();
  const ruleId = blockedDomains[domain];
  if (!ruleId) return;

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [ruleId],
    addRules: []
  });
  delete blockedDomains[domain];
  await saveBlockedDomains(blockedDomains);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "block-domain") {
    blockDomain(message.url)
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "unblock-domain") {
    unblockDomain(message.url)
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  return false;
});
