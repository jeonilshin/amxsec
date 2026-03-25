# AmxSec

A static analysis tool that detects real vulnerabilities in JavaScript code, simulates how attackers exploit them, and automatically blocks unsafe pull requests on GitHub.

Built for learning. The intentionally vulnerable target app (`target/app.js`) is a 500-line e-commerce API where every flaw is deliberately buried inside realistic, production-looking code — because that's exactly how vulnerabilities hide in real projects.

---

## Why long code matters

A 5-line example makes SQL injection obvious. A 500-line file with pagination helpers, middleware, validators, and 16 route handlers does not. The same dangerous line:

```js
const query = "SELECT * FROM users WHERE email = '" + email + "'";
```

…is trivial to spot alone. Buried inside a `handleLogin()` function after 30 lines of validation logic, it's easy to miss in a code review. That's the point of this project.

---

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/jeonilshin/amxsec/main/install.sh | bash
```

That's it. The `amxsec` command is now available globally.

```
amxsec --help
amxsec scan              # scan current directory
amxsec scan ./my-app     # scan a specific project folder
amxsec exploit           # show attack simulations for each finding
amxsec guard             # pre-push security gate (exits 1 if issues found)
```

**Manual install:**
```bash
git clone https://github.com/jeonilshin/amxsec.git
cd amxsec
npm install
npm install -g .
```

---

## Commands

### `scan` — Static Analysis

Analyzes every `.js` / `.ts` / `.py` / `.php` file in `./target`, reports exact line numbers, OWASP category, and step-by-step fix instructions.

```
╔══════════════════════════════════════════════════════════════╗
║      🤖 AI Security Scanner — Static Analysis Mode           ║
╚══════════════════════════════════════════════════════════════╝

  Scanning app.js... 14 issue(s)

══════════════════════════════════════════════════
 File : app.js
══════════════════════════════════════════════════
 ⚠   14 issue(s) found

  1. 🔴 [CRITICAL] Hardcoded Secret / API Key
     Line 35: secretKey: "sk_live_51NxzABC...",
     OWASP  : A07:2021 – Identification and Authentication Failures
     Fix:
       • Move all secrets to environment variables: process.env.SECRET_NAME
       • Use a .env file with the dotenv package (add .env to .gitignore)
       ...
```

Exit code `1` if any CRITICAL or HIGH issues are found — this is what fails GitHub Actions checks.

---

### `exploit` — Attack Simulation

For each vulnerability found, shows realistic attack payloads and their consequences. Educational only — no real network requests are made.

```
──────────────────────────────────────────────────────────────
 Simulating: SQL Injection
──────────────────────────────────────────────────────────────

  💣  Attack vector : SQL Injection — line 172
  Payloads:

    1) Auth bypass    →  ' OR '1'='1' --
    2) Data dump      →  ' UNION SELECT id,email,password_hash,role,NULL FROM users --
    3) Blind (time)   →  '; SELECT pg_sleep(5) --

  ┌─ Injected login query ─────────────────────────────────────
  │  SELECT id, name, email, role FROM users
  │    WHERE email = '' OR '1'='1' --'
  │    AND password_hash = 'irrelevant'
  │
  │  Result: WHERE clause is always TRUE → returns ALL users
  └────────────────────────────────────────────────────────────
```

---

### `guard` — Pre-Push Gate

Designed to be used as a git pre-push hook. Blocks the push if any issues exist.

```bash
# Add to .git/hooks/pre-push
#!/bin/sh
node index.js guard
```

---

## GitHub Actions — Automated PR Blocking

Two workflows are included in `.github/workflows/`:

### 1. `security-scan.yml` — Blocks unsafe merges

Runs on every push and pull request. If the scanner finds CRITICAL or HIGH issues, the workflow exits with code `1`, which **fails the GitHub status check** and prevents the PR from being merged.

**To enforce this:**
1. Push the repo to GitHub
2. Go to **Settings → Branches → Add branch protection rule**
3. Set the branch to `main`
4. Check **"Require status checks to pass before merging"**
5. Search for and select **"Static Security Analysis"**
6. Save

Now no PR can be merged into `main` until all CRITICAL and HIGH vulnerabilities are resolved.

### 2. `security-review.yml` — Automatic PR comments

When a pull request is opened or updated, the bot runs the scanner and posts a full report as a PR comment automatically:

```
🤖 AI Security Agent Report

══════════════════════════════════════════════════
 File : app.js
══════════════════════════════════════════════════
 ⚠   14 issue(s) found

  1. 🔴 [CRITICAL] Hardcoded Secret / API Key
     Line 35: secretKey: "sk_live_51NxzABC...
     ...
```

**Required setup:** The `GITHUB_TOKEN` secret is automatically available in GitHub Actions — no manual configuration needed for the comment bot.

---

## Vulnerability types detected

| ID | Type | Severity | OWASP |
|---|---|---|---|
| `HARDCODED_SECRET` | SECRET | CRITICAL | A07:2021 – Auth Failures |
| `SQL_INJECTION` | SQLI | CRITICAL | A03:2021 – Injection |
| `COMMAND_INJECTION` | CMDI | CRITICAL | A03:2021 – Injection |
| `XSS` | XSS | HIGH | A03:2021 – Injection |
| `WEAK_CRYPTO` | CRYPTO | HIGH | A02:2021 – Crypto Failures |

---

## Hidden vulnerabilities in `target/app.js`

The target file contains **14 intentionally hidden flaws**. Try to find them before running the scanner:

- Hardcoded Stripe live key, webhook secret, JWT secret, SendGrid key, Twilio token, admin password
- SQL injection in login (string concatenation after email format validation — looks safe)
- SQL injection in product search (ORDER BY injection via unsanitized `sortBy`/`order` params)
- Command injection in report export (`format` and date params reach `exec()` unsanitized)
- Reflected XSS in admin dashboard (`greeting` query param inserted directly into HTML)
- MD5 used for password hashing in login (looks secure next to the SHA-256 in register)
- IDOR on user profile and order endpoints (no ownership check — any user can read any profile)

---

## Project structure

```
.
├── index.js                          # CLI entry point (scan / exploit / guard)
├── scanner.js                        # Static analysis engine + rule definitions
├── exploiter.js                      # Attack simulation for each vulnerability type
├── target/
│   └── app.js                        # Intentionally vulnerable 500-line e-commerce API
└── .github/
    └── workflows/
        ├── security-scan.yml         # Blocks PRs with critical/high issues
        └── security-review.yml       # Posts scan report as PR comment
```

---

## Adding your own target files

Drop any `.js`, `.ts`, `.py`, or `.php` file into `./target/` and run `node index.js scan`. The scanner will analyze it automatically.

To add new detection rules, edit the `RULES` array in `scanner.js`. Each rule needs:
- `id`, `type`, `severity`, `name`
- `patterns` — array of RegExp objects tested line-by-line
- `owasp` — reference string
- `fix` — array of remediation steps

---

## License

MIT — free to use, fork, and build on for education and security tooling.
