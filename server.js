const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const https = require("https");
const nodemailer = require("nodemailer");

const PORT = process.env.PORT || 3000;
const SCAM_PAUSE_THRESHOLD = 50;
const APP_URL = process.env.APP_URL || `http://127.0.0.1:${PORT}`;
const DEFAULT_GUARDIAN_EMAIL = process.env.DEFAULT_GUARDIAN_EMAIL || "reyanshp0202@gmail.com";
const decisions = new Map();
const DATA_FILE = path.join(__dirname, "transactions.json");
const USERS_FILE = path.join(__dirname, "users.json");
const TRUSTED_EMAILS_FILE = path.join(__dirname, "trusted-emails.json");
const transactions = loadTransactions();
const users = loadUsers();
const trustedEmails = loadTrustedEmails();

function loadTransactions() {
  try {
    const saved = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    const list = Array.isArray(saved?.[0]?.value) ? saved[0].value : saved;
    return (Array.isArray(list) ? list : []).map((item) => ({
      ...item,
      amount: Number(item.amount),
      createdAt: new Date(item.createdAt)
    }));
  } catch (error) {
    return [];
  }
}

function saveTransactions() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(transactions, null, 2));
}

transactions.forEach((transaction) => {
  decisions.set(transaction.id, normalizeStatus(transaction.status));
});


function loadUsers() {
  try {
    const saved = JSON.parse(fs.readFileSync(USERS_FILE, "utf8"));
    const list = Array.isArray(saved?.[0]?.value) ? saved[0].value : saved;
    return Array.isArray(list) ? list : [];
  } catch (error) {
    return [];
  }
}

function saveUsers() {
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
}

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}


function loadTrustedEmails() {
  try {
    const saved = JSON.parse(fs.readFileSync(TRUSTED_EMAILS_FILE, "utf8"));
    return Array.isArray(saved) ? saved.map(normalizeEmail).filter(Boolean) : [];
  } catch (error) {
    return [];
  }
}

function saveTrustedEmails() {
  fs.writeFileSync(TRUSTED_EMAILS_FILE, JSON.stringify([...new Set(trustedEmails)].sort(), null, 2));
}

function isTrustedEmail(email) {
  return trustedEmails.includes(normalizeEmail(email));
}
function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return { salt, hash };
}

function passwordMatches(password, user) {
  const candidate = hashPassword(password, user.salt).hash;
  return crypto.timingSafeEqual(Buffer.from(candidate, "hex"), Buffer.from(user.passwordHash, "hex"));
}

function publicUser(user) {
  return {
    email: user.email,
    createdAt: user.createdAt
  };
}

function createSession(user) {
  user.sessionToken = crypto.randomUUID();
  user.lastLoginAt = new Date().toISOString();
  saveUsers();
  return user.sessionToken;
}

function getAuthUser(req) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";

  if (!token) {
    return null;
  }

  return users.find((user) => user.sessionToken === token) || null;
}
function send(res, status, type, body) {
  res.writeHead(status, { "Content-Type": type });
  res.end(body);
}

function sendFile(res, fileName) {
  const filePath = path.join(__dirname, fileName);

  fs.readFile(filePath, (error, data) => {
    if (error) {
      send(res, 404, "text/plain", "Not found");
      return;
    }

    send(res, 200, "text/html", data);
  });
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = "";

    req.on("data", (chunk) => {
      body += chunk;

      if (body.length > 1_000_000) {
        req.destroy();
        reject(new Error("Request body too large"));
      }
    });

    req.on("end", () => {
      try {
        resolve(JSON.parse(body || "{}"));
      } catch (error) {
        reject(error);
      }
    });

    req.on("error", reject);
  });
}

function lookupSafeBrowsing(url) {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!apiKey) return Promise.resolve({ available: false, matches: [] });

  const payload = JSON.stringify({
    client: { clientId: "safesend", clientVersion: "1.0" },
    threatInfo: {
      threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
      platformTypes: ["ANY_PLATFORM"],
      threatEntryTypes: ["URL"],
      threatEntries: [{ url }]
    }
  });

  return new Promise((resolve, reject) => {
    const request = https.request({
      hostname: "safebrowsing.googleapis.com",
      path: `/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      method: "POST",
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) },
      timeout: 8000
    }, (response) => {
      let body = "";
      response.on("data", (chunk) => { body += chunk; });
      response.on("end", () => {
        if (response.statusCode < 200 || response.statusCode >= 300) {
          reject(new Error(`Safe Browsing returned ${response.statusCode}`));
          return;
        }
        try {
          resolve({ available: true, matches: JSON.parse(body || "{}").matches || [] });
        } catch (error) {
          reject(error);
        }
      });
    });
    request.on("timeout", () => request.destroy(new Error("Safe Browsing request timed out")));
    request.on("error", reject);
    request.write(payload);
    request.end();
  });
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function createEmailTransport() {
  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) {
    return null;
  }

  return nodemailer.createTransport({
    service: "gmail",
    auth: {
      user: process.env.GMAIL_USER,
      pass: process.env.GMAIL_APP_PASSWORD.replace(/\s/g, "")
    }
  });
}

function withTimeout(promise, ms, message) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error(message)), ms))
  ]);
}

function buildDecisionUrl(action, transfer) {
  const baseUrl = (process.env.EMAIL_APP_URL || APP_URL)
    .replace("localhost", "127.0.0.1")
    .replace(/\/$/, "");
  return `${baseUrl}/api/${action}/${encodeURIComponent(transfer.id)}/${encodeURIComponent(transfer.token)}`;
}
async function sendPauseEmail(transfer) {
  const transport = createEmailTransport();

  if (!transport) {
    throw new Error("Missing GMAIL_USER or GMAIL_APP_PASSWORD");
  }

  const approveUrl = buildDecisionUrl("approve", transfer);
  const cancelUrl = buildDecisionUrl("cancel", transfer);
  const guardianEmail = transfer.userEmail || transfer.guardianEmail || DEFAULT_GUARDIAN_EMAIL;
  const senderName = escapeHtml(transfer.senderName);
  const receiverEmail = escapeHtml(transfer.receiverEmail);
  const amount = escapeHtml(Number(transfer.amount).toFixed(2));
  const riskScore = escapeHtml(transfer.risk?.score ?? 0);
  const riskLevel = escapeHtml(transfer.risk?.level ?? "Unknown");
  const alerts = transfer.risk?.alerts || [];
  const reasons = alerts.map((alert) => `<li>${escapeHtml(alert)}</li>`).join("");

  await transport.sendMail({
    from: `"SafeSend" <${process.env.GMAIL_USER}>`,
    to: guardianEmail,
    subject: `SafeSend paused a risky transfer for $${amount}`,
    html: `
      <div style="font-family: Arial, sans-serif; max-width: 560px; color: #101828;">
        <h2 style="margin-bottom: 12px;">SafeSend paused this transfer</h2>
        <p>SafeSend AI found a ${riskScore}/100 scam likelihood. Review the transfer before it continues.</p>
        <div style="margin: 18px 0; padding: 14px; border: 1px solid #d0d5dd; border-radius: 8px; background: #f8fbff;">
          <p style="margin: 0 0 10px;"><strong>Sender name:</strong><br>${senderName}</p>
          <p style="margin: 0 0 10px;"><strong>Sending amount:</strong><br>$${amount}</p>
          <p style="margin: 0 0 10px;"><strong>Receiver email:</strong><br>${receiverEmail}</p>
          <p style="margin: 0;"><strong>Risk:</strong><br>${riskLevel} (${riskScore}/100)</p>
        </div>
        <ul style="margin: 0 0 18px; padding-left: 20px;">${reasons}</ul>
        <table role="presentation" cellspacing="0" cellpadding="0" border="0" style="margin: 18px 0;">
          <tr>
            <td style="background: #157347; border-radius: 8px;">
              <a href="${approveUrl}" target="_blank" rel="noopener" style="display: block; padding: 12px 18px; color: #ffffff; font-weight: bold; text-decoration: none; font-family: Arial, sans-serif;">Approve</a>
            </td>
            <td style="width: 10px;"></td>
            <td style="background: #b42318; border-radius: 8px;">
              <a href="${cancelUrl}" target="_blank" rel="noopener" style="display: block; padding: 12px 18px; color: #ffffff; font-weight: bold; text-decoration: none; font-family: Arial, sans-serif;">Cancel</a>
            </td>
          </tr>
        </table>
        <p style="font-size: 13px; line-height: 1.5; color: #475467;">
          If the buttons do not open, use these links:<br>
          Approve: <a href="${approveUrl}" target="_blank" rel="noopener">${approveUrl}</a><br>
          Cancel: <a href="${cancelUrl}" target="_blank" rel="noopener">${cancelUrl}</a>
        </p>
      </div>
    `,
    text: [
      "SafeSend paused this transfer",
      `Sender name: ${transfer.senderName}`,
      `Sending amount: $${amount}`,
      `Receiver email: ${transfer.receiverEmail}`,
      `Risk: ${riskLevel} (${riskScore}/100)`,
      `Reasons: ${alerts.join("; ")}`,
      `Approve: ${approveUrl}`,
      `Cancel: ${cancelUrl}`
    ].join("\n")
  });
}
function normalizeStatus(status) {
  return String(status || "").toLowerCase();
}

function findTransaction(id) {
  return transactions.find((item) => item.id === id);
}

function decisionPathValue(url, action, index) {
  const parts = url.pathname.split("/").filter(Boolean).map((part) => decodeURIComponent(part));
  return parts[0] === "api" && parts[1] === action ? parts[index] : "";
}

function decisionId(url, action) {
  return decisionPathValue(url, action, 2) || url.searchParams.get("id") || "current";
}

function verifyToken(url, transaction, action) {
  const token = decisionPathValue(url, action, 3)
    || url.searchParams.get("token")
    || url.searchParams.get("amp;token");

  if (!transaction) {
    return false;
  }

  return token && token === transaction.token;
}

function analyzeTransferWithAI(transfer) {
  const amount = Number(transfer.amount);
  const alerts = [];
  let riskScore = 0;

  const senderTransactions = transactions.filter((item) => (
    item.senderName.toLowerCase() === transfer.senderName.toLowerCase()
  ));

  if (senderTransactions.length === 0) {
    riskScore += 10;
    alerts.push("First transfer from this sender.");
  } else {
    const averageAmount = senderTransactions.reduce((sum, item) => sum + item.amount, 0) / senderTransactions.length;

    if (amount > averageAmount * 5) {
      riskScore += 30;
      alerts.push("Transfer is much larger than this sender's usual amount.");
    }
  }

  const knownReceiver = senderTransactions.some((item) => (
    item.receiverEmail.toLowerCase() === transfer.receiverEmail.toLowerCase()
  ));

  if (!knownReceiver) {
    riskScore += 15;
    alerts.push("Receiver has not been used by this sender before.");
  }

  const recentTransfers = senderTransactions.filter((item) => (
    Date.now() - item.createdAt.getTime() < 5 * 60 * 1000
  ));

  if (recentTransfers.length >= 3) {
    riskScore += 25;
    alerts.push("Multiple transfers were submitted quickly.");
  }

  if (amount >= 1000) {
    riskScore += 25;
    alerts.push("Amount is at or above the auto-review limit.");
  }

  if (amount >= 5000) {
    riskScore += 20;
    alerts.push("Large transfer amount.");
  }

  if (amount >= 10000) {
    riskScore += 15;
    alerts.push("Very high transfer amount.");
  }

  riskScore = Math.min(riskScore, 100);

  const riskLevel = riskScore >= 80
    ? "Critical"
    : riskScore >= 60
      ? "High"
      : riskScore >= 30
        ? "Medium"
        : "Low";

  if (alerts.length === 0) {
    alerts.push("No suspicious activity detected.");
  }

  return {
    score: riskScore,
    level: riskLevel,
    alerts,
    detectedBy: "SafeSend AI"
  };
}

function decisionPage(status) {
  const page = {
    approved: {
      title: "Transfer approved",
      color: "#157347",
      mark: "OK",
      message: "Your approval has been saved."
    },
    canceled: {
      title: "Transfer canceled",
      color: "#b42318",
      mark: "!",
      message: "Your cancellation has been saved."
    },
    invalid: {
      title: "Invalid approval link",
      color: "#b42318",
      mark: "!",
      message: "This approval link is invalid or missing its security token."
    }
  }[status] || {
    title: "Transfer updated",
    color: "#23518f",
    mark: "OK",
    message: "Your choice has been saved."
  };

  return `
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>${page.title}</title>
      <style>
        body {
          margin: 0;
          min-height: 100vh;
          display: grid;
          place-items: center;
          background: #eef5ff;
          color: #101828;
          font-family: Arial, Helvetica, sans-serif;
        }

        main {
          width: min(440px, calc(100% - 32px));
          padding: 32px;
          border: 1px solid #cbdffd;
          border-radius: 8px;
          background: white;
          text-align: center;
          box-shadow: 0 16px 40px rgba(35, 81, 143, 0.12);
        }

        .mark {
          width: 60px;
          height: 60px;
          margin: 0 auto 18px;
          display: grid;
          place-items: center;
          border-radius: 999px;
          background: ${page.color};
          color: white;
          font-size: 30px;
          font-weight: 900;
        }

        h1 {
          margin: 0 0 10px;
          font-size: 30px;
        }

        p {
          margin: 0;
          color: #475467;
          line-height: 1.5;
        }
      </style>
    </head>
    <body>
      <main>
        <div class="mark">${page.mark}</div>
        <h1>${page.title}</h1>
        <p>${page.message} You can close this tab and return to SafeSend.</p>
      </main>
      <script>
        setTimeout(() => window.close(), 1200);
      </script>
    </body>
    </html>
  `;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);

  if (url.pathname === "/" || url.pathname === "/index.html") {
    sendFile(res, "index.html");
    return;
  }

  if (url.pathname === "/what-it-is.html") {
    sendFile(res, "what-it-is.html");
    return;
  }

  if (url.pathname === "/api/check-link" && req.method === "POST") {
    readJson(req)
      .then(async (payload) => {
        const link = String(payload.url || "").trim();
        if (!/^https?:\/\//i.test(link)) {
          send(res, 400, "application/json", JSON.stringify({ error: "A full http or https link is required" }));
          return;
        }
        const reputation = await lookupSafeBrowsing(link);
        send(res, 200, "application/json", JSON.stringify(reputation));
      })
      .catch((error) => {
        console.error(error);
        send(res, 502, "application/json", JSON.stringify({ error: "Could not check URL reputation", detail: error.message }));
      });
    return;
  }

  if (url.pathname === "/api/signup" && req.method === "POST") {
    readJson(req)
      .then((body) => {
        const email = normalizeEmail(body.email);
        const password = String(body.password || "");

        if (!email || !email.includes("@") || password.length < 6) {
          send(res, 400, "application/json", JSON.stringify({ error: "Enter an email and a password with at least 6 characters." }));
          return;
        }

        if (users.some((user) => user.email === email)) {
          send(res, 409, "application/json", JSON.stringify({ error: "An account with this email already exists." }));
          return;
        }

        const passwordData = hashPassword(password);
        const user = {
          id: crypto.randomUUID(),
          email,
          salt: passwordData.salt,
          passwordHash: passwordData.hash,
          createdAt: new Date().toISOString()
        };

        users.push(user);
        const token = createSession(user);
        send(res, 200, "application/json", JSON.stringify({ token, user: publicUser(user) }));
      })
      .catch((error) => {
        send(res, 500, "application/json", JSON.stringify({ error: "Could not create account", detail: error.message }));
      });
    return;
  }

  if (url.pathname === "/api/login" && req.method === "POST") {
    readJson(req)
      .then((body) => {
        const email = normalizeEmail(body.email);
        const password = String(body.password || "");
        const user = users.find((item) => item.email === email);

        if (!user || !passwordMatches(password, user)) {
          send(res, 401, "application/json", JSON.stringify({ error: "Invalid email or password." }));
          return;
        }

        const token = createSession(user);
        send(res, 200, "application/json", JSON.stringify({ token, user: publicUser(user) }));
      })
      .catch((error) => {
        send(res, 500, "application/json", JSON.stringify({ error: "Could not log in", detail: error.message }));
      });
    return;
  }

  if (url.pathname === "/api/me") {
    const user = getAuthUser(req);

    if (!user) {
      send(res, 401, "application/json", JSON.stringify({ error: "Not logged in" }));
      return;
    }

    send(res, 200, "application/json", JSON.stringify({ user: publicUser(user) }));
    return;
  }

  if (url.pathname === "/api/trusted-emails") {
    if (req.method === "GET") {
      send(res, 200, "application/json", JSON.stringify({ trustedEmails: [...new Set(trustedEmails)].sort() }));
      return;
    }

    const accountUser = getAuthUser(req);

    if (!accountUser) {
      send(res, 401, "application/json", JSON.stringify({ error: "Log in before changing trusted emails." }));
      return;
    }

    if (req.method === "POST") {
      readJson(req)
        .then((body) => {
          const email = normalizeEmail(body.email);

          if (!email || !email.includes("@")) {
            send(res, 400, "application/json", JSON.stringify({ error: "Enter a valid trusted email." }));
            return;
          }

          if (!trustedEmails.includes(email)) {
            trustedEmails.push(email);
            saveTrustedEmails();
          }

          send(res, 200, "application/json", JSON.stringify({ trustedEmails: [...new Set(trustedEmails)].sort() }));
        })
        .catch((error) => {
          send(res, 500, "application/json", JSON.stringify({ error: "Could not add trusted email", detail: error.message }));
        });
      return;
    }

    if (req.method === "DELETE") {
      const email = normalizeEmail(url.searchParams.get("email"));
      const index = trustedEmails.indexOf(email);

      if (index !== -1) {
        trustedEmails.splice(index, 1);
        saveTrustedEmails();
      }

      send(res, 200, "application/json", JSON.stringify({ trustedEmails: [...new Set(trustedEmails)].sort() }));
      return;
    }

    send(res, 405, "application/json", JSON.stringify({ error: "Method not allowed" }));
    return;
  }
  if (url.pathname === "/api/send-transfer" && req.method === "POST") {
    const accountUser = getAuthUser(req);

    if (!accountUser) {
      send(res, 401, "application/json", JSON.stringify({ error: "Log in before sending money." }));
      return;
    }

    readJson(req)
      .then(async (transfer) => {
        const id = crypto.randomUUID();
        const amount = Number(transfer.amount);

        const userEmail = transfer.userEmail || transfer.guardianEmail || DEFAULT_GUARDIAN_EMAIL;
        const claimedAccountEmail = normalizeEmail(transfer.accountEmail || accountUser.email);

        if (claimedAccountEmail !== accountUser.email) {
          send(res, 403, "application/json", JSON.stringify({ error: "You can only send from your logged-in account email." }));
          return;
        }

        if (!userEmail || !transfer.senderName || !transfer.receiverEmail || !Number.isFinite(amount) || amount <= 0) {
          send(res, 400, "application/json", JSON.stringify({ error: "Missing transfer details" }));
          return;
        }

        const savedTransfer = {
          id,
          token: crypto.randomUUID(),
          userEmail,
          senderName: transfer.senderName,
          receiverEmail: transfer.receiverEmail,
          amount,
          createdAt: new Date(),
          accountEmail: accountUser.email,
          trustedSender: isTrustedEmail(accountUser.email)
        };
        savedTransfer.risk = analyzeTransferWithAI(savedTransfer);
        const shouldPause = !savedTransfer.trustedSender && (savedTransfer.risk.score >= SCAM_PAUSE_THRESHOLD || amount >= 1000);
        savedTransfer.status = shouldPause ? "Paused" : "Approved";

        let emailSent = false;
        let emailError = "";

        if (shouldPause) {
          try {
            await withTimeout(sendPauseEmail(savedTransfer), 8000, "Gmail send timed out. Check the app password, internet, or Gmail account.");
            emailSent = true;
          } catch (error) {
            emailError = error.message;
            console.error("Could not send pause email:", error);
          }
        }

        decisions.set(id, shouldPause ? "paused" : "approved");
        transactions.unshift(savedTransfer);
        saveTransactions();

        send(res, 200, "application/json", JSON.stringify({
          id,
          token: savedTransfer.token,
          status: shouldPause ? "paused" : "approved",
          paused: shouldPause,
          notification: shouldPause ? "device" : null,
          accountEmail: savedTransfer.accountEmail,
          trustedSender: savedTransfer.trustedSender,
          emailSent,
          emailError,
          scamPauseThreshold: SCAM_PAUSE_THRESHOLD,
          risk: savedTransfer.risk
        }));
      })
      .catch((error) => {
        console.error(error);
        send(res, 500, "application/json", JSON.stringify({
          error: "Could not process transfer",
          detail: error.message
        }));
      });
    return;
  }

  if (url.pathname === "/api/approve" || url.pathname.startsWith("/api/approve/")) {
    const id = decisionId(url, "approve");
    const transaction = findTransaction(id);

    if (!verifyToken(url, transaction, "approve")) {
      send(res, 403, "text/html", decisionPage("invalid"));
      return;
    }

    if (transaction.status === "Canceled") {
      send(res, 200, "text/html", decisionPage(normalizeStatus(transaction.status)));
      return;
    }

    decisions.set(id, "approved");
    transaction.status = "Approved";
    saveTransactions();
    send(res, 200, "text/html", decisionPage("approved"));
    return;
  }

  if (url.pathname === "/api/cancel" || url.pathname.startsWith("/api/cancel/") || url.pathname === "/api/block" || url.pathname.startsWith("/api/block/")) {
    const action = url.pathname.startsWith("/api/block") ? "block" : "cancel";
    const id = decisionId(url, action);
    const transaction = findTransaction(id);

    if (!verifyToken(url, transaction, action)) {
      send(res, 403, "text/html", decisionPage("invalid"));
      return;
    }

    decisions.set(id, "canceled");
    transaction.status = "Canceled";
    saveTransactions();
    send(res, 200, "text/html", decisionPage("canceled"));
    return;
  }

  if (url.pathname === "/api/status") {
    const id = url.searchParams.get("id") || "current";
    const transaction = findTransaction(id);
    const status = transaction ? normalizeStatus(transaction.status) : decisions.get(id) || "pending";
    send(res, 200, "application/json", JSON.stringify({ id, status }));
    return;
  }

  if (url.pathname === "/api/transactions") {
    if (req.method === "DELETE") {
      const id = url.searchParams.get("id");
      const index = transactions.findIndex((item) => item.id === id);

      if (index === -1) {
        send(res, 404, "application/json", JSON.stringify({ error: "Transaction not found" }));
        return;
      }

      transactions.splice(index, 1);
      decisions.delete(id);
      saveTransactions();
      send(res, 200, "application/json", JSON.stringify({ ok: true }));
      return;
    }

    send(res, 200, "application/json", JSON.stringify(transactions.map((item) => ({
      id: item.id,
      userEmail: item.userEmail,
      accountEmail: item.accountEmail,
      trustedSender: item.trustedSender,
      senderName: item.senderName,
      receiverEmail: item.receiverEmail,
      amount: item.amount,
      status: item.status,
      risk: item.risk,
      createdAt: item.createdAt.toISOString()
    }))));
    return;
  }

  if (url.pathname === "/api/analytics") {
    const total = transactions.length;
    const pending = transactions.filter((item) => item.status === "Paused").length;
    const approved = transactions.filter((item) => item.status === "Approved").length;
    const canceled = transactions.filter((item) => item.status === "Canceled").length;
    const suspicious = transactions.filter((item) => item.risk.score >= 30).length;
    const totalVolume = transactions.reduce((sum, item) => sum + item.amount, 0);

    send(res, 200, "application/json", JSON.stringify({
      total,
      pending,
      approved,
      canceled,
      suspicious,
      totalVolume: Number(totalVolume.toFixed(2))
    }));
    return;
  }

  send(res, 404, "text/plain", "Not found");
});

server.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
