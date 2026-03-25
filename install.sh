#!/usr/bin/env bash
set -e

REPO_URL="https://github.com/jeonilshin/amxsec"
INSTALL_DIR="$HOME/.amxsec"

# ─── Colour helpers ──────────────────────────────────────────────────────────
GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}  ✅  $*${NC}"; }
err()  { echo -e "${RED}  ❌  $*${NC}"; exit 1; }
info() { echo -e "${YELLOW}  →   $*${NC}"; }

echo ""
echo "  Installing amxsec — Educational Security Scanner"
echo "  ─────────────────────────────────────────────────"
echo ""

# ─── Check dependencies ──────────────────────────────────────────────────────
command -v node >/dev/null 2>&1 || err "Node.js is required. Install from https://nodejs.org"
command -v npm  >/dev/null 2>&1 || err "npm is required (comes with Node.js)"

NODE_VERSION=$(node -e "process.stdout.write(process.versions.node)")
info "Node.js $NODE_VERSION detected"

# ─── Download ────────────────────────────────────────────────────────────────
if [ -d "$INSTALL_DIR" ]; then
  info "Updating existing installation at $INSTALL_DIR"
  git -C "$INSTALL_DIR" pull --quiet
else
  info "Downloading to $INSTALL_DIR"
  if command -v git >/dev/null 2>&1; then
    git clone --quiet "$REPO_URL" "$INSTALL_DIR"
  else
    mkdir -p "$INSTALL_DIR"
    curl -fsSL "$REPO_URL/archive/refs/heads/main.tar.gz" \
      | tar -xz -C "$INSTALL_DIR" --strip-components=1
  fi
fi

ok "Downloaded"

# ─── Install dependencies ────────────────────────────────────────────────────
info "Installing dependencies..."
cd "$INSTALL_DIR"
npm install --silent
ok "Dependencies installed"

# ─── Register global command ─────────────────────────────────────────────────
info "Registering amxsec command..."
npm install -g --silent .
ok "amxsec installed"

# ─── Done ────────────────────────────────────────────────────────────────────
echo ""
echo "  ─────────────────────────────────────────────────"
ok "Done!  Run:  amxsec --help"
echo ""
echo "  Quick start:"
echo "    amxsec scan              # scan current directory"
echo "    amxsec scan ./my-app     # scan a specific project"
echo "    amxsec exploit           # simulate attacks"
echo "    amxsec guard             # pre-push security gate"
echo ""
