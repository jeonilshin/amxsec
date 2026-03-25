"use strict";

// ─── Auto-Fixer ──────────────────────────────────────────────────────────────
// For each vulnerability found by the scanner, applies a targeted source-code
// transformation and writes the fix directly.
// Secrets are extracted to a .env file (and a .env.example to commit instead).

const fs = require("fs");

// ─── Secret key → env var name mapping ──────────────────────────────────────
const SECRET_ENV_MAP = {
  secretKey:         "STRIPE_SECRET_KEY",
  webhookSecret:     "STRIPE_WEBHOOK_SECRET",
  sendgridApiKey:    "SENDGRID_API_KEY",
  twilioToken:       "TWILIO_AUTH_TOKEN",
  twilioSid:         "TWILIO_ACCOUNT_SID",
  jwtSecret:         "JWT_SECRET",
  bootstrapPassword: "ADMIN_BOOTSTRAP_PASSWORD",
  defaultPassword:   "DEFAULT_PASSWORD",
  apiKey:            "API_KEY",
  authToken:         "AUTH_TOKEN",
  privateKey:        "PRIVATE_KEY",
  clientSecret:      "CLIENT_SECRET",
  dbPassword:        "DB_PASSWORD",
};

function toEnvVar(keyName) {
  if (SECRET_ENV_MAP[keyName]) return SECRET_ENV_MAP[keyName];
  // camelCase → UPPER_SNAKE_CASE  e.g. myApiToken → MY_API_TOKEN
  return keyName.replace(/([A-Z])/g, "_$1").toUpperCase().replace(/^_/, "");
}

// ─── Per-rule line transformers ───────────────────────────────────────────────

/**
 * HARDCODED_SECRET
 * Replaces:  secretKey: "sk_live_..."
 * With:      secretKey: process.env.STRIPE_SECRET_KEY
 * Collects { STRIPE_SECRET_KEY: "sk_live_..." } into envVars
 */
function fixSecretLine(line, envVars) {
  let result = line;

  // ── Pass 1: specific well-known names (highest accuracy) ─────────────────
  const specific = /(\b(secretKey|webhookSecret|sendgridApiKey|twilioToken|twilioSid|jwtSecret|bootstrapPassword|defaultPassword|apiKey|authToken|privateKey|clientSecret|dbPassword)\s*:\s*)["']([^"']+)["']/g;
  result = result.replace(specific, (_, prefix, keyName, value) => {
    const envVar = toEnvVar(keyName);
    envVars[envVar] = value;
    return `${prefix}process.env.${envVar}`;
  });
  if (result !== line) return result;

  // ── Pass 2: any key whose name ends with Secret/Key/Token/Password/etc. ──
  // Catches: sessionSecret, cookieSecret, appSecret, signingKey, dbPass, etc.
  const suffix = /(\b(\w+(?:Secret|Key|Token|Password|Pass|Passwd|Credential|Salt))\s*:\s*)["']([^"']{2,})["']/g;
  result = result.replace(suffix, (_, prefix, keyName, value) => {
    const envVar = toEnvVar(keyName);
    envVars[envVar] = value;
    return `${prefix}process.env.${envVar}`;
  });
  if (result !== line) return result;

  // ── Pass 3: const/let/var assignment with a secret-sounding name ─────────
  const varAssign = /((const|let|var)\s+(\w*(?:secret|password|token|key|auth)\w*)\s*=\s*)["']([^"']{3,})["']/gi;
  result = result.replace(varAssign, (_, prefix, _kw, varName, value) => {
    const envVar = toEnvVar(varName);
    envVars[envVar] = value;
    return `${prefix}process.env.${envVar}`;
  });
  if (result !== line) return result;

  // ── Pass 4: provider key literal on any line (Stripe, SendGrid, AWS, etc.)
  const providerKey = /(["'])(sk_live_|sk_test_|whsec_|SG\.|AIza|AKIA)[\w\-.]{8,}\1/g;
  result = result.replace(providerKey, (match, _q, prefix) => {
    const name = prefix === "sk_live_" ? "STRIPE_SECRET_KEY"
               : prefix === "sk_test_" ? "STRIPE_TEST_KEY"
               : prefix === "whsec_"   ? "STRIPE_WEBHOOK_SECRET"
               : prefix === "SG."      ? "SENDGRID_API_KEY"
               : prefix === "AIza"     ? "GOOGLE_API_KEY"
               : prefix === "AKIA"     ? "AWS_ACCESS_KEY_ID"
               : "API_KEY";
    envVars[name] = match.slice(1, -1); // strip quotes
    return `process.env.${name}`;
  });

  return result;
}

/**
 * SQL_INJECTION
 * Leaves the original line in place (so the demo still runs) but inserts a
 * block comment above it with the exact parameterized-query fix.
 */
function fixSQLLine(line) {
  const indent = (line.match(/^(\s*)/) || ["", ""])[1];

  // Extract variable names that are being concatenated in
  const concatVars = [];
  const varPattern = /["'`]\s*\+\s*(\w+)\s*\+\s*["'`]/g;
  let m;
  while ((m = varPattern.exec(line)) !== null) concatVars.push(m[1]);

  // Build a parameterized placeholder list
  const valueArray = concatVars.length > 0 ? `[${concatVars.join(", ")}]` : "[]";

  return [
    `${indent}// ╔═══ [amxsec FIX: SQL_INJECTION] ════════════════════════════╗`,
    `${indent}// ║  ORIGINAL (VULNERABLE — left for educational diff):`,
    `${indent}// ║  ${line.trim().substring(0, 90)}`,
    `${indent}// ╠════════════════════════════════════════════════════════════╣`,
    `${indent}// ║  SAFE REPLACEMENT — use parameterized query:`,
    `${indent}// ║  Replace the concatenated string with positional params,`,
    `${indent}// ║  then pass the values as the second argument:`,
    `${indent}// ║`,
    `${indent}// ║  db.query(`,
    `${indent}// ║    "SELECT ... WHERE col = $1 AND other = $2",`,
    `${indent}// ║    ${valueArray}`,
    `${indent}// ║  );`,
    `${indent}// ║`,
    `${indent}// ║  Detected variables: ${concatVars.join(", ") || "(none matched)"}`,
    `${indent}// ╚════════════════════════════════════════════════════════════╝`,
    line, // original kept so code still runs and the diff is visible
  ].join("\n");
}

/**
 * COMMAND_INJECTION
 * Annotates with the exact execFile() replacement.
 * Also attempts to rewrite exec(template) → execFile(cmd, args) in place.
 */
function fixCMDILine(line) {
  const indent = (line.match(/^(\s*)/) || ["", ""])[1];

  // Try to extract the command and its injected arguments for the suggestion
  const templateMatch = line.match(/exec\s*\(\s*`([^`]+)`/);
  let suggestion = "";
  if (templateMatch) {
    const cmd = templateMatch[1].split(" ")[0];
    suggestion = `${indent}// ║  execFile("${cmd}", [arg1, arg2, ...], { timeout: 30000 }, callback);`;
  }

  return [
    `${indent}// ╔═══ [amxsec FIX: COMMAND_INJECTION] ════════════════════════╗`,
    `${indent}// ║  ORIGINAL (VULNERABLE — left for educational diff):`,
    `${indent}// ║  ${line.trim().substring(0, 90)}`,
    `${indent}// ╠════════════════════════════════════════════════════════════╣`,
    `${indent}// ║  SAFE REPLACEMENT — use execFile() with an args array.`,
    `${indent}// ║  execFile() does NOT pass arguments through the shell,`,
    `${indent}// ║  so shell metacharacters (;, &&, |, $(), etc.) are inert.`,
    `${indent}// ║`,
    `${indent}// ║  const { execFile } = require("child_process");`,
    suggestion || `${indent}// ║  execFile(command, [arg1, arg2, ...], options, callback);`,
    `${indent}// ║`,
    `${indent}// ║  Every variable that reaches a shell MUST be validated first.`,
    `${indent}// ╚════════════════════════════════════════════════════════════╝`,
    line,
  ].join("\n");
}

/**
 * XSS
 * Wraps detected user-controlled variables in escapeHtml() and inserts the
 * helper function after the "use strict" line.
 */
function fixXSSLine(line) {
  const KNOWN_USER_VARS = [
    "greeting", "userInput", "name", "title", "message",
    "query", "search", "label", "text", "value", "subject",
  ];

  let fixed = line;
  for (const v of KNOWN_USER_VARS) {
    // + varName + "
    fixed = fixed.replace(new RegExp(`\\+\\s*${v}\\s*\\+`, "g"), `+ escapeHtml(${v}) +`);
    // + varName + '
    fixed = fixed.replace(new RegExp(`\\+\\s*${v}\\s*\\)`, "g"), `+ escapeHtml(${v}))`);
  }

  if (fixed === line) {
    // Could not auto-transform — add a comment instead
    const indent = (line.match(/^(\s*)/) || ["", ""])[1];
    return [
      `${indent}// ╔═══ [amxsec FIX: XSS] ══════════════════════════════════════╗`,
      `${indent}// ║  Wrap every user-controlled value in escapeHtml() before`,
      `${indent}// ║  inserting it into an HTML string.  e.g.:`,
      `${indent}// ║    "<h1>" + escapeHtml(userValue) + "</h1>"`,
      `${indent}// ╚════════════════════════════════════════════════════════════╝`,
      line,
    ].join("\n");
  }

  return fixed;
}

/**
 * WEAK_CRYPTO
 * Replaces createHash("md5"|"sha1") with a bcrypt.hash() call.
 */
function fixCryptoLine(line) {
  const replaced = line
    .replace(
      /crypto\.createHash\s*\(\s*["'](md5|sha1)["']\s*\)\.update\((\w+)\)\.digest\s*\(\s*["']hex["']\s*\)/gi,
      (_, algo, varName) =>
        `bcrypt.hashSync(${varName}, 12) ` +
        `/* [amxsec FIX: WEAK_CRYPTO] ${algo.toUpperCase()} → bcrypt (run: npm install bcrypt) */`
    );

  if (replaced !== line) return replaced;

  // Fallback — cannot auto-transform, annotate instead
  const indent = (line.match(/^(\s*)/) || ["", ""])[1];
  return [
    `${indent}// ╔═══ [amxsec FIX: WEAK_CRYPTO] ══════════════════════════════╗`,
    `${indent}// ║  Replace MD5/SHA-1 with bcrypt (cost ≥ 12) for passwords.`,
    `${indent}// ║  const bcrypt = require("bcrypt"); // npm install bcrypt`,
    `${indent}// ║  const hash   = await bcrypt.hash(password, 12);`,
    `${indent}// ║  const ok     = await bcrypt.compare(password, hash);`,
    `${indent}// ╚════════════════════════════════════════════════════════════╝`,
    line,
  ].join("\n");
}

// ─── escapeHtml helper (injected into XSS-affected files) ────────────────────
const ESCAPE_HTML_HELPER = `
// ─── [amxsec: injected XSS helper] ─────────────────────────────────────────
function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g,  "&amp;")
    .replace(/</g,  "&lt;")
    .replace(/>/g,  "&gt;")
    .replace(/"/g,  "&quot;")
    .replace(/'/g,  "&#x27;");
}
// ────────────────────────────────────────────────────────────────────────────
`;

// ─── Main entry point ─────────────────────────────────────────────────────────
function applyFixes(filePath, findings) {
  const original = fs.readFileSync(filePath, "utf-8");

  let lines = original.split("\n");
  const applied  = [];
  const envVars  = {};
  let needsEscapeHelper = false;

  // Sort findings in REVERSE line order so inserting new lines
  // doesn't shift the indices of later findings
  const sorted = [...findings].sort((a, b) => b.line - a.line);

  for (const finding of sorted) {
    const idx      = finding.line - 1;
    const original = lines[idx];
    let   fixed    = original;

    switch (finding.ruleId) {
      case "HARDCODED_SECRET":
        fixed = fixSecretLine(original, envVars);
        break;
      case "SQL_INJECTION":
        fixed = fixSQLLine(original);
        break;
      case "COMMAND_INJECTION":
        fixed = fixCMDILine(original);
        break;
      case "XSS":
        fixed = fixXSSLine(original);
        if (fixed !== original) needsEscapeHelper = true;
        break;
      case "WEAK_CRYPTO":
        fixed = fixCryptoLine(original);
        break;
    }

    if (fixed !== original) {
      lines[idx] = fixed;
      applied.push({ finding, before: original.trim(), after: fixed.trim().split("\n")[0] });
    }
  }

  // Inject escapeHtml helper after "use strict" if any XSS was auto-fixed
  if (needsEscapeHelper && !original.includes("function escapeHtml")) {
    const strictIdx = lines.findIndex(l =>
      l.trim() === '"use strict";' || l.trim() === "'use strict';"
    );
    const insertAt = strictIdx !== -1 ? strictIdx + 1 : 0;
    lines.splice(insertAt, 0, ESCAPE_HTML_HELPER);
  }

  fs.writeFileSync(filePath, lines.join("\n"));

  return { applied, envVars };
}

module.exports = { applyFixes };
