const sampleMail = `From: Account Security <support@paypaI-security.com>
Reply-To: verify-now@account-check.example
Subject: Account locked - verify immediately
Authentication-Results: spf=fail dkim=fail dmarc=fail

Dear user,

Your account has been locked due to unusual activity. You must verify your password within 30 minutes or your account will be permanently closed.

Click here: http://paypaI-security.com/login/verify

Attachment: invoice-update.zip

Confirm your password and card details to restore access.`;

const safeMail = `From: IT Service Desk <it-servicedesk@school.edu>
Reply-To: it-servicedesk@school.edu
Subject: Scheduled Wi-Fi maintenance on Saturday
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hello students,

The IT department will perform scheduled Wi-Fi maintenance this Saturday from 2:00 AM to 4:00 AM.

No action is required from you. You can view the maintenance notice on the official school status page:
https://status.school.edu/maintenance

Thank you,
IT Service Desk`;

const riskyKeywords = [
  "urgent",
  "immediately",
  "locked",
  "suspended",
  "password",
  "otp",
  "verify",
  "payment",
  "card details",
  "login",
  "account",
  "attachment",
  "final warning"
];

const rules = [
  {
    name: "Urgent message",
    severity: "high",
    points: 20,
    check: (text) => /\b(urgent|immediately|locked|suspended|expires|within\s+\d+\s+(minutes|hours)|final warning)\b/i.test(text),
    reason: "The email creates pressure to act quickly."
  },
  {
    name: "Password request",
    severity: "high",
    points: 25,
    check: (text) => /\b(password|otp|passcode|login credentials|verify your account)\b/i.test(text),
    reason: "The email asks for sensitive login information."
  },
  {
    name: "Payment request",
    severity: "high",
    points: 18,
    check: (text) => /\b(card details|credit card|payment|pay now|bank account|release fee)\b/i.test(text),
    reason: "The email asks for money or banking details."
  },
  {
    name: "Generic greeting",
    severity: "low",
    points: 10,
    check: (text) => /\b(dear user|dear customer|dear employee|hello customer)\b/i.test(text),
    reason: "The greeting is not personal."
  },
  {
    name: "Suspicious link",
    severity: "medium",
    points: 18,
    check: (text) => /https?:\/\/[^\s]+/i.test(text) && /\b(login|verify|secure|account|support)\b/i.test(text),
    reason: "The email contains a link with suspicious wording."
  },
  {
    name: "Sender and reply-to mismatch",
    severity: "medium",
    points: 14,
    check: (text) => {
      const from = getHeader(text, "from");
      const replyTo = getHeader(text, "reply-to");
      if (!from || !replyTo) return false;
      return getDomain(from) !== getDomain(replyTo);
    },
    reason: "The sender domain and reply-to domain are different."
  },
  {
    name: "Fake or lookalike brand",
    severity: "high",
    points: 17,
    check: (text) => /\b(paypaI|micros0ft|g00gle|arnazon|account-check|verify-now)\b/i.test(text),
    reason: "The email uses a fake-looking brand or domain."
  },
  {
    name: "Attachment warning",
    severity: "high",
    points: 15,
    check: (text) => /\b(attachment|invoice\.zip|document\.exe|enable macros|open the attached)\b/i.test(text),
    reason: "The email mentions a suspicious attachment."
  },
  {
    name: "Header authentication failure",
    severity: "high",
    points: 20,
    check: (text) => /\b(spf=fail|dkim=fail|dmarc=fail|authentication-results:.*fail)\b/is.test(text),
    reason: "Email authentication headers show SPF, DKIM, or DMARC failure."
  },
  {
    name: "Dangerous attachment type",
    severity: "high",
    points: 22,
    check: (text) => extractAttachments(text).some((file) => /\.(exe|scr|bat|cmd|js|vbs|jar|zip|rar|iso)$/i.test(file)),
    reason: "The email contains or mentions a risky attachment file type."
  },
  {
    name: "Poor URL reputation signs",
    severity: "medium",
    points: 16,
    check: (text) => analyzeUrlReputation(extractLinks(text)).some((item) => item.risk !== "Low"),
    reason: "One or more URLs have reputation warning signs."
  },
  {
    name: "Suspicious domain age pattern",
    severity: "medium",
    points: 12,
    check: (text) => estimateDomainAgeRisk(text).some((item) => item.risk !== "Low"),
    reason: "One or more domains look newly created or temporary based on naming patterns."
  },
  {
    name: "Subtle account action request",
    severity: "medium",
    points: 16,
    check: (text) => /https?:\/\/[^\s]+/i.test(text) && /\b(sign in|confirm|review|revalidate|account review|preference|activity|document|invoice)\b/i.test(text),
    reason: "The email asks the user to open a link for account, document, invoice, or activity review."
  },
  {
    name: "Sensitive department using unusual domain",
    severity: "medium",
    points: 14,
    check: (text) => {
      const from = getHeader(text, "from");
      const domain = getDomain(from);
      const sensitiveSender = /\b(it service desk|payroll|billing|academic records|security notifications|records office)\b/i.test(from);
      const trustedDomain = /\.(edu|gov)$/i.test(domain) || /\b(company\.com|school\.edu)\b/i.test(domain);
      return sensitiveSender && domain && !trustedDomain;
    },
    reason: "The sender claims to be a trusted department but uses an unusual external-looking domain."
  },
  {
    name: "External portal wording",
    severity: "medium",
    points: 12,
    check: (text) => /\b(portal|service-center|school-support|school-docs|company-benefits|vendor-portal|account-service)\b/i.test(text),
    reason: "The message uses portal or service-style wording often seen in realistic phishing domains."
  },
  {
    name: "Limited access window",
    severity: "low",
    points: 8,
    check: (text) => /\b(24 hours|end of the week|remain active|this week|current cycle)\b/i.test(text),
    reason: "The email creates a mild time limit or review window."
  }
];

const form = document.getElementById("detectorForm");
const emailInput = document.getElementById("emailInput");
const clearButton = document.getElementById("clearButton");
const scoreCard = document.getElementById("scoreCard");
const riskScore = document.getElementById("riskScore");
const riskLabel = document.getElementById("riskLabel");
const resultText = document.getElementById("resultText");
const reasonList = document.getElementById("reasonList");
const barFill = document.getElementById("barFill");
const wordCount = document.getElementById("wordCount");
const linkCount = document.getElementById("linkCount");
const signalCount = document.getElementById("signalCount");
const lowSeverity = document.getElementById("lowSeverity");
const mediumSeverity = document.getElementById("mediumSeverity");
const highSeverity = document.getElementById("highSeverity");
const linkList = document.getElementById("linkList");
const actionText = document.getElementById("actionText");
const copyReportButton = document.getElementById("copyReportButton");
const headerList = document.getElementById("headerList");
const attachmentList = document.getElementById("attachmentList");
const urlReputationList = document.getElementById("urlReputationList");
const domainAgeList = document.getElementById("domainAgeList");
const trustScore = document.getElementById("trustScore");
const downloadReportButton = document.getElementById("downloadReportButton");
const highlightBox = document.getElementById("highlightBox");
const historyList = document.getElementById("historyList");

let lastReport = "No scan report available.";

function getHeader(text, headerName) {
  const pattern = new RegExp(`^${headerName}:\\s*(.+)$`, "im");
  const match = text.match(pattern);
  return match ? match[1].trim() : "";
}

function getDomain(value) {
  const email = value.match(/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/i);
  return email ? email[1].toLowerCase() : value.toLowerCase();
}

function getLevel(score) {
  if (score >= 85) {
    return {
      label: "Critical Risk Phishing",
      className: "critical",
      color: "#ff2d55",
      message: "This email is extremely dangerous. Report it immediately and do not interact with it."
    };
  }

  if (score >= 70) {
    return {
      label: "High Risk Phishing",
      className: "danger",
      color: "#b42318",
      message: "This email looks dangerous. Do not click links or share information."
    };
  }

  if (score >= 35) {
    return {
      label: "Medium Risk",
      className: "warning",
      color: "#a35a00",
      message: "This email has warning signs. Verify it before taking action."
    };
  }

  return {
    label: "Low Risk",
    className: "safe",
    color: "#166647",
    message: "This email has few warning signs, but still check sender and links."
  };
}

function extractLinks(text) {
  return text.match(/https?:\/\/[^\s]+/gi) || [];
}

function extractAttachments(text) {
  const matches = text.match(/\b[\w.-]+\.(exe|scr|bat|cmd|js|vbs|jar|zip|rar|iso|docm|xlsm|pdf|docx|xlsx)\b/gi);
  return matches ? [...new Set(matches)] : [];
}

function extractDomains(text) {
  const linkDomains = extractLinks(text)
    .map((link) => {
      try {
        return new URL(link).hostname.toLowerCase();
      } catch {
        return "";
      }
    })
    .filter(Boolean);

  const emailDomains = [...text.matchAll(/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/gi)].map((match) => match[1].toLowerCase());
  return [...new Set([...linkDomains, ...emailDomains])];
}

function countWords(text) {
  return text.trim() ? text.trim().split(/\s+/).length : 0;
}

function getRecommendedAction(score) {
  if (score >= 85) {
    return "Report immediately. Do not reply, click links, open attachments, or forward sensitive information.";
  }

  if (score >= 70) {
    return "Report this email as phishing. Do not click links, open attachments, or share any information.";
  }

  if (score >= 35) {
    return "Verify this email using an official website or trusted contact before taking action.";
  }

  return "This email appears lower risk, but still check the sender address and links before trusting it.";
}

function getSeverityCounts(found) {
  return found.reduce(
    (counts, item) => {
      counts[item.severity] += 1;
      return counts;
    },
    { low: 0, medium: 0, high: 0 }
  );
}

function escapeHtml(value) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function highlightRiskWords(text) {
  if (!text.trim()) return "No email scanned yet.";
  let escaped = escapeHtml(text);

  riskyKeywords.forEach((keyword) => {
    const pattern = new RegExp(`\\b(${keyword.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})\\b`, "gi");
    escaped = escaped.replace(pattern, "<mark>$1</mark>");
  });

  return escaped;
}

function saveScanHistory(result) {
  const history = JSON.parse(localStorage.getItem("mailDetectorHistory") || "[]");
  history.unshift({
    date: new Date().toLocaleString(),
    score: result.score,
    label: result.level.label,
    signals: result.found.length
  });
  localStorage.setItem("mailDetectorHistory", JSON.stringify(history.slice(0, 5)));
  renderHistory();
}

function renderHistory() {
  const history = JSON.parse(localStorage.getItem("mailDetectorHistory") || "[]");
  if (!history.length) {
    historyList.innerHTML = "<li>No scan history yet.</li>";
    return;
  }

  historyList.innerHTML = history
    .map((item) => `<li><strong>${item.label}</strong> - Score ${item.score}, Signals ${item.signals}<br>${item.date}</li>`)
    .join("");
}

function analyzeHeaders(text) {
  const checks = [
    { name: "SPF", fail: /\bspf=fail\b/i, pass: /\bspf=pass\b/i },
    { name: "DKIM", fail: /\bdkim=fail\b/i, pass: /\bdkim=pass\b/i },
    { name: "DMARC", fail: /\bdmarc=fail\b/i, pass: /\bdmarc=pass\b/i }
  ];

  const results = checks.map((check) => {
    if (check.fail.test(text)) return `${check.name}: Failed authentication`;
    if (check.pass.test(text)) return `${check.name}: Passed authentication`;
    return `${check.name}: Not found in pasted email`;
  });

  const returnPath = getHeader(text, "return-path");
  const from = getHeader(text, "from");
  if (returnPath && from && getDomain(returnPath) !== getDomain(from)) {
    results.push("Return-Path: Domain does not match From address");
  }

  return results;
}

function scanAttachments(text) {
  const files = extractAttachments(text);
  if (!files.length) return ["No attachment filenames found in pasted email."];

  return files.map((file) => {
    if (/\.(exe|scr|bat|cmd|js|vbs|jar)$/i.test(file)) {
      return `${file}: High risk executable or script file`;
    }
    if (/\.(zip|rar|iso)$/i.test(file)) {
      return `${file}: Medium risk archive file`;
    }
    if (/\.(docm|xlsm)$/i.test(file)) {
      return `${file}: Medium risk macro-enabled document`;
    }
    return `${file}: Common file type, still verify before opening`;
  });
}

function analyzeUrlReputation(links) {
  if (!links.length) return [];

  return links.map((link) => {
    const reasons = [];
    let host = "";

    try {
      const url = new URL(link);
      host = url.hostname.toLowerCase();
      if (url.protocol === "http:") reasons.push("uses insecure HTTP");
      if (/\d+\.\d+\.\d+\.\d+/.test(host)) reasons.push("uses IP address instead of domain");
      if ((host.match(/\./g) || []).length >= 3) reasons.push("has many subdomains");
      if (/(login|verify|secure|account|support|update)/i.test(link)) reasons.push("uses sensitive action words");
      if (/(bit\.ly|tinyurl|t\.co|shorturl)/i.test(host)) reasons.push("uses shortened URL");
      if (/(paypaI|micros0ft|g00gle|arnazon)/i.test(host)) reasons.push("possible brand lookalike");
    } catch {
      reasons.push("URL format could not be parsed");
    }

    return {
      link,
      risk: reasons.length >= 2 ? "High" : reasons.length === 1 ? "Medium" : "Low",
      reasons: reasons.length ? reasons : ["no obvious URL reputation issues"]
    };
  });
}

function estimateDomainAgeRisk(text) {
  const domains = extractDomains(text);
  if (!domains.length) return [];

  return domains.map((domain) => {
    const reasons = [];
  if (/(verify|secure|login|account|update|support|check|now)/i.test(domain)) {
      reasons.push("contains urgent account/security keywords");
    }
    if (/(portal|service|docs|benefits|records|billing|vendor|payroll)/i.test(domain)) {
      reasons.push("uses business-service wording that should be verified");
    }
    if (domain.split("-").length >= 3) {
      reasons.push("uses multiple hyphens, common in throwaway domains");
    }
    if (/(example|temp|free|fastmail)/i.test(domain)) {
      reasons.push("looks temporary, demo, or non-official");
    }
    if (/(paypaI|micros0ft|g00gle|arnazon)/i.test(domain)) {
      reasons.push("possible lookalike domain");
    }

    return {
      domain,
      risk: reasons.length >= 2 ? "High" : reasons.length === 1 ? "Medium" : "Low",
      reasons: reasons.length ? reasons : ["no new-domain pattern detected"]
    };
  });
}

function detect(text) {
  const found = rules.filter((rule) => rule.check(text));
  const score = Math.min(100, found.reduce((total, rule) => total + rule.points, 0));
  const links = extractLinks(text);
  return {
    score,
    trust: 100 - score,
    found,
    level: getLevel(score),
    links,
    words: countWords(text),
    severity: getSeverityCounts(found),
    action: getRecommendedAction(score),
    headers: analyzeHeaders(text),
    attachments: scanAttachments(text),
    reputation: analyzeUrlReputation(links),
    domainAge: estimateDomainAgeRisk(text)
  };
}

function showResult(result) {
  riskScore.textContent = result.score;
  riskLabel.textContent = result.level.label;
  resultText.textContent = result.level.message;
  scoreCard.className = `score-card ${result.level.className}`;
  barFill.style.width = `${result.score}%`;
  barFill.style.background = result.level.color;
  wordCount.textContent = result.words;
  linkCount.textContent = result.links.length;
  signalCount.textContent = result.found.length;
  lowSeverity.textContent = result.severity.low;
  mediumSeverity.textContent = result.severity.medium;
  highSeverity.textContent = result.severity.high;
  trustScore.textContent = result.trust;
  actionText.textContent = result.action;
  highlightBox.innerHTML = highlightRiskWords(emailInput.value);
  lastReport = buildReport(result);
  saveScanHistory(result);

  if (result.found.length === 0) {
    reasonList.innerHTML = "<li>No major phishing signs found.</li>";
    return;
  }

  reasonList.innerHTML = result.found
    .map((item) => `<li><strong>${item.name}:</strong> ${item.reason}</li>`)
    .join("");

  linkList.innerHTML = result.links.length
    ? result.links.map((link) => `<li>${link}</li>`).join("")
    : "<li>No links detected in this email.</li>";

  headerList.innerHTML = result.headers.map((item) => `<li>${item}</li>`).join("");
  attachmentList.innerHTML = result.attachments.map((item) => `<li>${item}</li>`).join("");
  urlReputationList.innerHTML = result.reputation.length
    ? result.reputation.map((item) => `<li><strong>${item.risk}:</strong> ${item.link}<br>${item.reasons.join(", ")}</li>`).join("")
    : "<li>No URLs found for reputation checking.</li>";
  domainAgeList.innerHTML = result.domainAge.length
    ? result.domainAge.map((item) => `<li><strong>${item.risk}:</strong> ${item.domain}<br>${item.reasons.join(", ")}</li>`).join("")
    : "<li>No domains found for age estimation.</li>";
}

function resetResult() {
  riskScore.textContent = "0";
  riskLabel.textContent = "No email checked";
  resultText.textContent = "Paste an email and click Detect.";
  reasonList.innerHTML = "<li>No result yet.</li>";
  scoreCard.className = "score-card";
  barFill.style.width = "0";
  wordCount.textContent = "0";
  linkCount.textContent = "0";
  signalCount.textContent = "0";
  lowSeverity.textContent = "0";
  mediumSeverity.textContent = "0";
  highSeverity.textContent = "0";
  trustScore.textContent = "100";
  linkList.innerHTML = "<li>No links found yet.</li>";
  headerList.innerHTML = "<li>No header scan yet.</li>";
  attachmentList.innerHTML = "<li>No attachment scan yet.</li>";
  urlReputationList.innerHTML = "<li>No URL reputation scan yet.</li>";
  domainAgeList.innerHTML = "<li>No domain age check yet.</li>";
  actionText.textContent = "Scan an email to see the recommended action.";
  highlightBox.textContent = "No email scanned yet.";
  lastReport = "No scan report available.";
}

function buildReport(result) {
  const reasons = result.found.length
    ? result.found.map((item) => `- ${item.name}: ${item.reason}`).join("\n")
    : "- No major phishing signs found.";

  const links = result.links.length ? result.links.map((link) => `- ${link}`).join("\n") : "- No links detected.";
  const headers = result.headers.map((item) => `- ${item}`).join("\n");
  const attachments = result.attachments.map((item) => `- ${item}`).join("\n");
  const reputation = result.reputation.length
    ? result.reputation.map((item) => `- ${item.risk}: ${item.link} (${item.reasons.join(", ")})`).join("\n")
    : "- No URLs found.";
  const domainAge = result.domainAge.length
    ? result.domainAge.map((item) => `- ${item.risk}: ${item.domain} (${item.reasons.join(", ")})`).join("\n")
    : "- No domains found.";

  return `Mail Phishing Detector Report
Risk Score: ${result.score}
Trust Score: ${result.trust}
Risk Level: ${result.level.label}
Words: ${result.words}
Links: ${result.links.length}
Signals: ${result.found.length}

Reasons:
${reasons}

Detected Links:
${links}

Email Header Analysis:
${headers}

Attachment Scan:
${attachments}

URL Reputation:
${reputation}

Domain Age Estimate:
${domainAge}

Recommended Action:
${result.action}`;
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const text = emailInput.value.trim();
  if (!text) {
    resetResult();
    return;
  }
  showResult(detect(text));
});

if (clearButton) {
  clearButton.addEventListener("click", () => {
    emailInput.value = "";
    resetResult();
  });
}

if (clearButton) {
  clearButton.addEventListener("click", () => {
    emailInput.value = "";
    resetResult();
  });
}

emailInput.addEventListener("input", () => {
  const text = emailInput.value;
  wordCount.textContent = countWords(text);
  linkCount.textContent = extractLinks(text).length;
});

copyReportButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(lastReport);
    copyReportButton.textContent = "Report Copied";
    setTimeout(() => {
      copyReportButton.textContent = "Copy Report";
    }, 1400);
  } catch {
    copyReportButton.textContent = "Copy Failed";
    setTimeout(() => {
      copyReportButton.textContent = "Copy Report";
    }, 1400);
  }
});

downloadReportButton.addEventListener("click", () => {
  const file = new Blob([lastReport], { type: "text/plain" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(file);
  link.download = "mail-phishing-scan-report.txt";
  link.click();
  URL.revokeObjectURL(link.href);
});

renderHistory();
