# SafeSend Link Guard

This extension blocks domains that SafeSend flags and stores locally. It blocks the domain across Chrome using Chrome dynamic network rules.

## Install for development

1. Open `chrome://extensions` in Chrome.
2. Turn on **Developer mode**.
3. Select **Load unpacked**.
4. Select this `chrome-extension` folder.
5. Refresh `http://localhost:3000`.

When SafeSend blocks a link, Chrome blocks its domain. Selecting **Unblock** in SafeSend removes Chrome's rule for that domain.

## Test Chrome blocking directly

Click the SafeSend Link Guard icon in Chrome's toolbar, paste a full URL, and select **Block domain**. The popup confirms whether Chrome accepted the rule. Then open the same URL in a new tab.
