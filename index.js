#!/usr/bin/env node
"use strict";

const fs   = require("fs");
const path = require("path");
const { analyzeFile, printReport } = require("./scanner");
const { simulateExploit }          = require("./exploiter");
const { runBattle }                = require("./battle");

// amxsec <command> [path]   e.g.  amxsec scan ./my-project
const args    = process.argv.slice(2);
const command = args.find(a => !a.startsWith("-")) || "";
const pathArg = args.find(a => !a.startsWith("-") && a !== command);

// Default: scan the current working directory (where you run the command)
// Fallback to ./target if it exists and no path was given (demo mode)
const TARGET_DIR = pathArg
  ? path.resolve(pathArg)
  : fs.existsSync(path.join(process.cwd(), "target"))
    ? path.join(process.cwd(), "target")
    : process.cwd();

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", "out", ".next",
  "vendor", "coverage", "__pycache__", ".cache", "tmp", "log",
]);

function getTargetFiles(dir = TARGET_DIR, results = []) {
  if (!fs.existsSync(dir)) {
    console.error(`Error: path not found: ${dir}`);
    process.exit(1);
  }
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name) && !entry.name.startsWith(".")) {
        getTargetFiles(path.join(dir, entry.name), results);
      }
    } else if (/\.(js|ts|py|php)$/.test(entry.name)) {
      const full = path.join(dir, entry.name);
      results.push({
        name: path.relative(TARGET_DIR, full),  // relative path for display
        path: full,
      });
    }
  }
  return results;
}

function summarize(allFindings) {
  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const byType     = {};

  for (const f of allFindings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byType[f.type]         = (byType[f.type]         || 0) + 1;
  }

  return { bySeverity, byType, total: allFindings.length };
}

// ─── SCAN ────────────────────────────────────────────────────────────────────
async function runScan() {
  console.log("╔══════════════════════════════════════════════════════════════╗");
  console.log("║      🤖 AI Security Scanner — Static Analysis Mode           ║");
  console.log("╚══════════════════════════════════════════════════════════════╝\n");

  const files = getTargetFiles();
  const allFindings = [];

  for (const file of files) {
    process.stdout.write(`  Scanning ${file.name}...`);
    await sleep(500);

    const findings = analyzeFile(file.path);
    allFindings.push(...findings);
    console.log(` ${findings.length} issue(s)`);

    printReport(file.name, findings);
    await sleep(200);
  }

  const { bySeverity, byType, total } = summarize(allFindings);
  const W = 44;

  console.log("╔══════════════════════════════════════════════════════════════╗");
  console.log("║                       Scan Summary                           ║");
  console.log("╠══════════════════════════════════════════════════════════════╣");
  console.log(`║  Total Issues  :  ${String(total).padEnd(W)}║`);
  console.log(`║  🔴 Critical   :  ${String(bySeverity.CRITICAL || 0).padEnd(W)}║`);
  console.log(`║  🟠 High       :  ${String(bySeverity.HIGH     || 0).padEnd(W)}║`);
  console.log(`║  🟡 Medium     :  ${String(bySeverity.MEDIUM   || 0).padEnd(W)}║`);
  console.log(`║  🟢 Low        :  ${String(bySeverity.LOW      || 0).padEnd(W)}║`);

  if (Object.keys(byType).length > 0) {
    console.log("╠══════════════════════════════════════════════════════════════╣");
    console.log("║  By Type:                                                     ║");
    for (const [type, count] of Object.entries(byType)) {
      console.log(`║    ${type.padEnd(12)}: ${String(count).padEnd(W - 6)}║`);
    }
  }

  console.log("╚══════════════════════════════════════════════════════════════╝\n");

  // Non-zero exit code = GitHub Actions marks the check as FAILED
  // This blocks the PR from being merged until issues are fixed
  const critical = bySeverity.CRITICAL || 0;
  const high     = bySeverity.HIGH     || 0;

  if (critical + high > 0) {
    console.log(`  ❌ ${critical} critical + ${high} high severity issues found.`);
    console.log(`  Fix them and re-run: node index.js scan\n`);
    process.exit(1);
  } else {
    console.log("  ✅ No critical or high severity issues found.\n");
    process.exit(0);
  }
}

// ─── EXPLOIT ─────────────────────────────────────────────────────────────────
async function runExploit() {
  console.log("╔══════════════════════════════════════════════════════════════╗");
  console.log("║      💣 Attack Simulation Mode — Educational Only            ║");
  console.log("╚══════════════════════════════════════════════════════════════╝\n");
  console.log("  This shows what an attacker would do with each vulnerability.\n");

  const files = getTargetFiles();

  for (const file of files) {
    const findings = analyzeFile(file.path);

    if (findings.length === 0) {
      console.log(`  ✅ ${file.name}: no vulnerabilities to simulate.\n`);
      continue;
    }

    console.log(`\n  Target : ${file.name}  (${findings.length} issue(s))\n`);

    for (const finding of findings) {
      await sleep(400);
      simulateExploit(finding);
    }
  }

  console.log("\n  Simulation complete.\n");
}

// ─── GUARD ───────────────────────────────────────────────────────────────────
async function runGuard() {
  console.log("╔══════════════════════════════════════════════════════════════╗");
  console.log("║      🛡  Guard Mode — Pre-Push Security Check                ║");
  console.log("╚══════════════════════════════════════════════════════════════╝\n");
  console.log("  Checking files before allowing git push...\n");

  const files = getTargetFiles();
  let blocked = false;
  const allFindings = [];

  for (const file of files) {
    await sleep(300);
    const findings = analyzeFile(file.path);
    allFindings.push(...findings);

    if (findings.length > 0) {
      blocked = true;
      console.log(`  ❌ BLOCKED : ${file.name}`);
      findings.forEach(f => {
        console.log(`     → [${f.severity}] ${f.name}  (line ${f.line})`);
      });
      console.log("");
    } else {
      console.log(`  ✅ Clean   : ${file.name}`);
    }
  }

  const { total } = summarize(allFindings);
  console.log("\n  ────────────────────────────────────────────────────────────");

  if (blocked) {
    console.log(`\n  ❌ Push BLOCKED — ${total} issue(s) must be resolved first.`);
    console.log("  Run 'node index.js scan' for detailed fixes + line numbers.\n");
    process.exit(1);
  } else {
    console.log("\n  ✅ All files passed. Push is allowed.\n");
    process.exit(0);
  }
}

// ─── REVERT ──────────────────────────────────────────────────────────────────
async function runRevert() {
  console.log("╔══════════════════════════════════════════════════════════════╗");
  console.log("║      ↩  Revert Mode — Restoring Vulnerable Demo Target       ║");
  console.log("╚══════════════════════════════════════════════════════════════╝\n");

  // Look for the baseline in: (1) next to index.js (global install), (2) cwd
  const searchRoots = [__dirname, process.cwd()];
  let targetDir = null;

  for (const root of searchRoots) {
    const candidate = path.join(root, "target", "app.js.baseline");
    if (fs.existsSync(candidate)) {
      targetDir = path.join(root, "target");
      break;
    }
  }

  if (!targetDir) {
    console.error("  ❌  target/app.js.baseline not found.");
    console.error("     The global install is outdated. Run this from the amxsec project directory:\n");
    console.error("       npm install -g .\n");
    console.error("     Then run 'amxsec revert' again.\n");
    process.exit(1);
  }

  const baseline = path.join(targetDir, "app.js.baseline");
  const appJs    = path.join(targetDir, "app.js");
  const envFile  = path.join(targetDir, ".env");
  const envEx    = path.join(targetDir, ".env.example");

  fs.copyFileSync(baseline, appJs);
  console.log("  ✅  target/app.js  — restored to original vulnerable state");

  let removed = 0;
  for (const f of [envFile, envEx]) {
    if (fs.existsSync(f)) {
      fs.unlinkSync(f);
      console.log(`  ✅  ${path.relative(targetDir, f) === path.basename(f) ? "target/" + path.basename(f) : f}  — deleted`);
      removed++;
    }
  }
  if (removed === 0) {
    console.log("  ℹ   No .env files found (already clean)");
  }

  console.log("\n  Target is back to its original state.");
  console.log("  Run 'amxsec scan' to confirm, then 'amxsec battle' to demo.\n");
}

// ─── FIX ─────────────────────────────────────────────────────────────────────
async function runFix() {
  const { applyFixes } = require("./fixer");

  console.log("╔══════════════════════════════════════════════════════════════╗");
  console.log("║      🔧 Auto-Fix Mode — Applying Security Patches            ║");
  console.log("╚══════════════════════════════════════════════════════════════╝\n");

  const files    = getTargetFiles();
  const allEnvVars = {};
  let   totalFixed = 0;
  let   filesFixed = 0;

  for (const file of files) {
    const findings = analyzeFile(file.path);

    if (findings.length === 0) {
      console.log(`  ✅ ${file.name}: clean — nothing to fix`);
      continue;
    }

    await sleep(300);
    console.log(`\n  🔧 Fixing: ${file.name}  (${findings.length} issue(s) found)`);

    const { applied, envVars } = applyFixes(file.path, findings);
    Object.assign(allEnvVars, envVars);
    totalFixed += applied.length;
    if (applied.length > 0) filesFixed++;

    for (const { finding, before, after } of applied) {
      console.log(`\n     [${finding.severity}] ${finding.name}  — line ${finding.line}`);
      console.log(`     Before : ${before.substring(0, 85)}`);
      console.log(`     After  : ${after.substring(0, 85)}`);
    }

    if (applied.length > 0) {
      console.log(`\n     ✅ ${applied.length} fix(es) applied`);
    } else {
      console.log(`     ⚠  ${findings.length} issue(s) found but could not be auto-transformed.`);
      console.log(`        Run 'amxsec scan' for manual fix instructions.`);
    }
  }

  // Write .env and .env.example when secrets were extracted
  if (Object.keys(allEnvVars).length > 0) {
    const envPath        = path.join(TARGET_DIR, ".env");
    const envExamplePath = path.join(TARGET_DIR, ".env.example");

    const envContent = Object.entries(allEnvVars)
      .map(([k, v]) => `${k}=${v}`)
      .join("\n") + "\n";

    const envExampleContent =
      "# Copy this file to .env and fill in the real values.\n" +
      "# NEVER commit .env — add it to .gitignore.\n" +
      Object.keys(allEnvVars).map(k => `${k}=`).join("\n") + "\n";

    fs.writeFileSync(envPath,        envContent);
    fs.writeFileSync(envExamplePath, envExampleContent);

    console.log(`\n  ──────────────────────────────────────────────────────────────`);
    console.log(`  📄 .env created          — ${Object.keys(allEnvVars).length} secret(s) extracted from source code`);
    console.log(`  📄 .env.example created  — safe to commit (values are blank)`);
    console.log(`  ⚠  Add .env to .gitignore RIGHT NOW if you haven't already!\n`);
  }

  console.log(`\n  ══════════════════════════════════════════════════════════════`);
  console.log(`  🔧 ${totalFixed} fix(es) applied across ${filesFixed} file(s)`);
  console.log(`  Run 'amxsec scan' to verify all remaining issues.\n`);
}

// ─── HELP ────────────────────────────────────────────────────────────────────
function showHelp() {
  console.log("");
  console.log("  amxsec — Educational Security Scanner");
  console.log("");
  console.log("  Usage:");
  console.log("    amxsec <command> [path]");
  console.log("");
  console.log("  Commands:");
  console.log("    scan     [path]   Scan for vulnerabilities (default: current directory)");
  console.log("    exploit  [path]   Multi-step attack simulation + blue-team perspective");
  console.log("    guard    [path]   Pre-push gate — exits 1 if any critical/high issues");
  console.log("    battle            Live attack vs defense — press [D] to deploy defender");
  console.log("    fix      [path]   Auto-patch issues: extract secrets to .env, annotate");
  console.log("    revert            Restore target/app.js to original vulnerable state");
  console.log("                      SQL/CMDI lines with safe replacements, wrap XSS values");
  console.log("");
  console.log("  Examples:");
  console.log("    amxsec scan                  # scan current directory");
  console.log("    amxsec scan ./my-project     # scan a specific folder");
  console.log("    amxsec exploit               # full attack chain + defender alerts");
  console.log("    amxsec fix                   # auto-patch what can be fixed");
  console.log("    amxsec guard                 # block push if issues exist");
  console.log("");
  console.log("  Exit codes:");
  console.log("    0   No critical/high issues found");
  console.log("    1   Issues found  (used by GitHub Actions to block the PR)");
  console.log("");
  console.log("  Detects: SQL injection, command injection, hardcoded secrets,");
  console.log("           XSS, weak cryptography (MD5/SHA-1 on passwords)");
  console.log("");
}

// ─── Entry ───────────────────────────────────────────────────────────────────
async function main() {
  if      (command === "scan")    await runScan();
  else if (command === "exploit") await runExploit();
  else if (command === "guard")   await runGuard();
  else if (command === "fix")     await runFix();
  else if (command === "battle")  await runBattle();
  else if (command === "revert")  await runRevert();
  else                            showHelp();
}

main().catch(err => {
  console.error("Fatal:", err.message);
  process.exit(1);
});
