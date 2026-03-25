"use strict";

const fs = require("fs");

// ─── Vulnerability Detection Rules ─────────────────────────────────────────
// Each rule has one or more regex patterns tested line-by-line.
// Matching reports the exact line number and code snippet.

const RULES = [
  // ── CRITICAL ──────────────────────────────────────────────────────────────

  {
    id: "HARDCODED_SECRET",
    type: "SECRET",
    severity: "CRITICAL",
    name: "Hardcoded Secret / API Key",
    patterns: [
      // ── Specific well-known key names (original) ──
      /(?:secretKey|webhookSecret|sendgridApiKey|twilioToken)\s*:\s*["'][^"']{6,}["']/,
      /(?:jwtSecret|bootstrapPassword|defaultPassword)\s*:\s*["'][^"']{4,}["']/,

      // ── Provider key prefixes (Stripe, SendGrid, AWS, Google, Twilio) ──
      /(?:sk_live_|sk_test_|whsec_|SG\.|AIza|AKIA|rk_live_)[\w\-.]{8,}/,

      // ── Generic "secret-sounding" property names with a hardcoded string ──
      // Catches: sessionSecret: "MEAN", cookieSecret: "abc", appSecret: "xyz"
      // Also: session_secret = "value", COOKIE_SECRET = "value"
      /(?:session|cookie|app|signing|encrypt|auth|access|private|client|api|jwt|db|database|redis)\s*[_-]?\s*(?:secret|key|token|password|pass|passwd|credential|hash|salt)\s*[:=]\s*["'][^"']{3,}["']/i,

      // ── Variable assignment: const/let/var password = "literal" ──
      /(?:const|let|var)\s+(?:password|passwd|secret|token|apiKey|api_key|authKey|auth_token|private_key|access_key|client_secret)\s*=\s*["'][^"']{3,}["']/i,

      // ── Python / PHP style: PASSWORD = "value" or $password = "value" ──
      /\b(?:PASSWORD|SECRET_KEY|API_KEY|AUTH_TOKEN|PRIVATE_KEY|DATABASE_PASSWORD)\s*=\s*["'][^"']{3,}["']/,
      /\$(?:password|secret|token|api_key|auth_token)\s*=\s*["'][^"']{3,}["']/i,
    ],
    owasp: "A07:2021 – Identification and Authentication Failures",
    fix: [
      "Move all secrets to environment variables: process.env.SECRET_NAME",
      "Use a .env file with the dotenv package (add .env to .gitignore)",
      "For production, use a secrets manager: AWS Secrets Manager or HashiCorp Vault",
      "If already committed: run BFG Repo Cleaner or git filter-repo to purge history",
    ],
  },

  {
    id: "SQL_INJECTION",
    type: "SQLI",
    severity: "CRITICAL",
    name: "SQL Injection",
    patterns: [
      // String concatenation with SQL keywords (original)
      /(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|ILIKE|LIKE|JOIN)\b[^;\n]*["'`]\s*\+\s*\w+/i,

      // Template literal with SQL keywords: `SELECT * FROM users WHERE id = ${id}`
      /(?:SELECT|INSERT|UPDATE|DELETE|WHERE|SET|VALUES)\b[^`\n]*\$\{/i,

      // Python: cursor.execute("... " + var) or cursor.execute(f"... {var}")
      /cursor\.execute\s*\(\s*(?:[^)]*\+\s*\w+|f["'][^"']*\{)/i,

      // PHP: mysql_query / mysqli / PDO with concatenation
      /(?:mysql_query|mysqli_query|->query)\s*\([^)]*\.\s*\$(?!\w*\[)/i,
    ],
    owasp: "A03:2021 – Injection",
    fix: [
      "Use parameterized queries: db.query('SELECT * FROM users WHERE id = $1', [id])",
      "NEVER concatenate user input directly into SQL strings",
      "Use an ORM (Sequelize, Prisma, Drizzle) which parameterizes by default",
      "Input validation (isEmail, isUUID, etc.) is NOT a substitute for parameterization",
    ],
  },

  {
    id: "NOSQL_INJECTION",
    type: "NOSQLI",
    severity: "CRITICAL",
    name: "NoSQL Injection (MongoDB)",
    patterns: [
      // find/findOne/update/delete with req.body|query|params in the args
      /(?:\.find|\.findOne|\.findById|\.findByIdAndUpdate|\.updateOne|\.updateMany|\.deleteOne|\.deleteMany|\.count|\.aggregate)\s*\([^)]*req\.(?:body|query|params)/i,

      // Passing req.body directly to a Mongoose model constructor
      /new\s+\w+\s*\(\s*req\.body\s*\)/,

      // $where operator with user input — executes arbitrary JS server-side
      /\$where\s*:\s*(?:req\.|["'`].*req\.)/i,

      // Object.assign or spread of req.body into a query
      /Object\.assign\s*\(\s*(?:\{\s*\}|[^,)]+),\s*req\.body\s*\)/i,
    ],
    owasp: "A03:2021 – Injection",
    fix: [
      "Never pass req.body/query/params directly into a MongoDB query",
      "Explicitly whitelist and extract only the fields you need: const { username } = req.body",
      "Use mongoose-sanitize or express-mongo-sanitize to strip $ and . from input",
      "Avoid $where — it executes JavaScript server-side and is almost always injectable",
    ],
  },

  {
    id: "COMMAND_INJECTION",
    type: "CMDI",
    severity: "CRITICAL",
    name: "Command Injection",
    patterns: [
      // Template literal in exec/execSync (original)
      /exec\s*\(`[^`]*\$\{/,
      /execSync\s*\(`[^`]*\$\{/,

      // String concatenation in exec (original)
      /exec\s*\(\s*["'][^"']*["']\s*\+\s*\w+/,

      // Any exec/spawn with req.* anywhere in the call
      /(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\([^)]*req\.(?:body|query|params)/i,

      // Python: os.system / subprocess with user input or f-string
      /(?:os\.system|subprocess\.(?:call|run|Popen|check_output))\s*\([^)]*(?:\+\s*\w+|f["'][^"']*\{)/i,

      // eval() with anything that could be user-controlled
      /\beval\s*\(\s*(?:[^)]*req\.|[^)]*body\.|[^)]*query\.|[^)]*params\.)/i,
    ],
    owasp: "A03:2021 – Injection",
    fix: [
      "Use execFile() with an arguments array instead of exec() with a string",
      "Whitelist every value that can reach a shell command",
      "Avoid passing user-controlled data to shell commands entirely",
      "Consider using a native Node.js library instead of shelling out",
    ],
  },

  // ── HIGH ──────────────────────────────────────────────────────────────────

  {
    id: "XSS",
    type: "XSS",
    severity: "HIGH",
    name: "Cross-Site Scripting (XSS)",
    patterns: [
      // HTML string + variable concatenation (original)
      /"[^"]*<[a-zA-Z][^>]*>[^"]*"\s*\+\s*\w+/,
      /\+\s*\w+\s*\+\s*"[^"]*<\/[a-zA-Z]+>/,

      // EJS unescaped output: <%- var %>  (safe is <%=)
      // <%- renders raw HTML — always a potential XSS sink
      /<%[-]\s*(?![-=\s]*(?:include|partial|layout)\s*\()/,

      // res.send / res.write / res.end with req.* concatenated in
      /res\s*\.\s*(?:send|write|end)\s*\([^)]*\+\s*req\./,
      /res\s*\.\s*(?:send|write|end)\s*\([^)\n]*req\.(?:body|query|params)/,

      // innerHTML / outerHTML / document.write — classic DOM XSS sinks
      /(?:innerHTML|outerHTML)\s*\+?=(?!.*(?:escapeHtml|DOMPurify|sanitize|encode))/,
      /document\.write\s*\(/,
    ],
    owasp: "A03:2021 – Injection",
    fix: [
      "Escape user data before inserting into HTML (use the 'he' or 'DOMPurify' library)",
      "In EJS: use <%= var %> (auto-escaped) instead of <%- var %> (raw/unsafe)",
      "Set Content-Security-Policy and X-Content-Type-Options response headers",
      "Never build HTML by concatenating user-supplied strings directly",
    ],
  },

  {
    id: "PATH_TRAVERSAL",
    type: "PATH",
    severity: "HIGH",
    name: "Path Traversal",
    patterns: [
      // fs operations with req.* directly in the path argument
      /(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|stat|access)\s*\([^)]*req\.(?:body|query|params)/i,

      // path.join / path.resolve with req.* — allows ../../../etc/passwd
      /path\.(?:join|resolve)\s*\([^)]*req\.(?:body|query|params)/i,

      // res.sendFile / res.download with user input
      /res\.(?:sendFile|download)\s*\([^)]*req\.(?:body|query|params)/i,

      // require() with user-controlled value — arbitrary code execution
      /\brequire\s*\(\s*req\.(?:body|query|params)/i,

      // Python: open() with user input
      /\bopen\s*\([^)]*(?:request\.|req\.|flask\.request\.|params\[)/i,
    ],
    owasp: "A01:2021 – Broken Access Control",
    fix: [
      "Never use user input directly in file paths",
      "Whitelist allowed filenames/extensions: const ALLOWED = ['about.html', 'faq.html']",
      "Use path.basename() to strip directory traversal: path.basename(req.query.file)",
      "Resolve the final path and verify it starts with your intended base directory",
      "Example: if (!resolved.startsWith(BASE_DIR)) return res.status(403).end()",
    ],
  },

  {
    id: "INSECURE_REDIRECT",
    type: "REDIRECT",
    severity: "HIGH",
    name: "Open Redirect",
    patterns: [
      // res.redirect() with user-controlled URL
      /res\.redirect\s*\([^)]*req\.(?:body|query|params)/i,

      // window.location or document.location set from user input
      /(?:window\.location|document\.location|location\.href)\s*=\s*(?:[^;]*req\.|[^;]*[?&](?:url|redirect|next|return))/i,

      // header('Location: ' + user_input) in PHP
      /header\s*\(\s*["']Location:\s*["']\s*\.\s*\$/i,
    ],
    owasp: "A01:2021 – Broken Access Control",
    fix: [
      "Never redirect to a URL taken directly from user input",
      "Use a whitelist of allowed redirect destinations",
      "If you must redirect dynamically, use a token/index mapped to a URL server-side",
      "Validate the URL starts with your own origin before redirecting",
    ],
  },

  {
    id: "WEAK_CRYPTO",
    type: "CRYPTO",
    severity: "HIGH",
    name: "Weak Cryptography (MD5 / SHA-1 for passwords)",
    patterns: [
      // Node.js crypto module
      /createHash\s*\(\s*["']md5["']\s*\)/i,
      /createHash\s*\(\s*["']sha1["']\s*\)/i,

      // md5 npm package: md5(password)
      /\bmd5\s*\(\s*(?:password|passwd|pass|secret|pin|pwd)/i,

      // Python hashlib
      /hashlib\.(?:md5|sha1)\s*\(/i,

      // PHP: md5($password) or sha1($password)
      /(?:md5|sha1)\s*\(\s*\$(?:password|passwd|pass|pin|secret)/i,
    ],
    owasp: "A02:2021 – Cryptographic Failures",
    fix: [
      "Never use MD5 or SHA-1 for passwords — they are cryptographically broken",
      "Use bcrypt:   const hash = await bcrypt.hash(password, 12)",
      "Or argon2:   const hash = await argon2.hash(password)",
      "For non-password integrity (checksums), use SHA-256 or SHA-3 at minimum",
    ],
  },
];

// ─── Analysis Engine ────────────────────────────────────────────────────────
function analyzeFile(filePath) {
  let content;
  try {
    content = fs.readFileSync(filePath, "utf-8");
  } catch (e) {
    console.error(`  [Scanner] Could not read ${filePath}: ${e.message}`);
    return [];
  }

  const lines = content.split("\n");
  const findings = [];

  for (const rule of RULES) {
    const reportedLines = new Set(); // one finding per line per rule

    for (const rawPattern of rule.patterns) {
      lines.forEach((line, idx) => {
        const trimmed = line.trim();

        // Skip pure comment lines
        if (
          trimmed.startsWith("//") ||
          trimmed.startsWith("*") ||
          trimmed.startsWith("/*")
        ) return;

        // Re-create RegExp each call to avoid stateful /g lastIndex issues
        const re = new RegExp(rawPattern.source, rawPattern.flags.replace("g", ""));

        // Skip lines already annotated by `amxsec fix` — look back up to 25
        // lines for the specific annotation marker for this rule.
        const annotationMarker = `[amxsec FIX: ${rule.id}]`;
        const lookbackStart    = Math.max(0, idx - 25);
        const alreadyFixed     = lines
          .slice(lookbackStart, idx)
          .some(l => l.includes(annotationMarker));

        if (re.test(line) && !reportedLines.has(idx + 1) && !alreadyFixed) {
          reportedLines.add(idx + 1);
          findings.push({
            ruleId:   rule.id,
            type:     rule.type,
            severity: rule.severity,
            name:     rule.name,
            line:     idx + 1,
            snippet:  trimmed.length > 95 ? trimmed.substring(0, 95) + "…" : trimmed,
            owasp:    rule.owasp,
            fix:      rule.fix,
          });
        }
      });
    }
  }

  // Sort by line number so the report reads top-to-bottom
  return findings.sort((a, b) => a.line - b.line);
}

// ─── Report Printer ─────────────────────────────────────────────────────────
function printReport(filename, findings) {
  const SEV_ICON = { CRITICAL: "🔴", HIGH: "🟠", MEDIUM: "🟡", LOW: "🟢" };
  const LINE = "═".repeat(62);

  console.log(`\n${LINE}`);
  console.log(` File : ${filename}`);
  console.log(LINE);

  if (findings.length === 0) {
    console.log(" ✅ No vulnerabilities detected.\n");
    return;
  }

  console.log(` ⚠   ${findings.length} issue(s) found\n`);

  findings.forEach((f, i) => {
    const icon = SEV_ICON[f.severity] || "⚪";
    console.log(`  ${i + 1}. ${icon} [${f.severity}] ${f.name}`);
    console.log(`     Line ${f.line}: ${f.snippet}`);
    console.log(`     OWASP  : ${f.owasp}`);
    console.log(`     Fix:`);
    f.fix.forEach(tip => console.log(`       • ${tip}`));
    console.log("");
  });
}

module.exports = { analyzeFile, printReport, RULES };
