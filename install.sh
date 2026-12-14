#!/usr/bin/env bash
# ARTEX installer: 1) Docker deployment  2) Build and run locally
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
# Silent variant for secrets: no echo, prompt on stderr (safe inside $(...)).
ask_secret(){  local p="$1" d="${2:-}" a=""; read -rsp "$p: " a || true; echo >&2; echo "${a:-$d}"; }
# Escape &, | and \ for use in the replacement side of sed s|...|...| (audit S4).
sed_escape(){  printf '%s' "$1" | sed 's/[&|\]/\\&/g'; }
# Escape a string for safe inclusion in a JSON string literal (config.json
# heredoc below): replies typed at the prompts may contain quotes or
# backslashes that would otherwise corrupt the JSON — or break out of the
# string entirely (audit: install heredoc).
json_escape(){
  local s=$1
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  s=${s//$'\t'/\\t}
  printf '%s' "$s"
}
# Pinned SHA-256 of https://get.docker.com (audit: install-docker-script).
# Verification fails closed on mismatch; bump deliberately after reviewing
# upstream changes.
DOCKER_SCRIPT_SHA256="c9e2607b313b7a208027fa225b9d0454e72c9ff4cd0e2c5f7a9edd8eb6a890e4"
verify_docker_script(){
  local actual
  actual="$(sha256sum "$1" | cut -d' ' -f1)"
  [ "$actual" = "$DOCKER_SCRIPT_SHA256" ]
}
# Verify the pulled artex image against the digest published with its release
# (audit: imagem-latest-tag). The image tag is mutable — a re-pointed tag must
# not start unverified. $1 = image tag ("latest" or a release tag like v1.2.3).
verify_artex_image_digest(){
  local tag="${1:-latest}" expected="" actual="" dl="" rel="https://api.github.com/repos/luizrabelo/artex/releases/latest"
  [ "$tag" != "latest" ] && rel="https://api.github.com/repos/luizrabelo/artex/releases/tags/$tag"
  dl="$(curl -fsSL "$rel" | grep -o '"browser_download_url": *"[^"]*docker-digest\.txt"' | head -n 1 | cut -d'"' -f4)"
  [ -n "$dl" ] || die "Could not locate docker-digest.txt for release '$tag'; refusing to start an unverified image"
  expected="$(curl -fsSL "$dl" | tr -d '[:space:]')"
  actual="$(docker image inspect --format='{{index .RepoDigests 0}}' "ghcr.io/luizrabelo/artex:$tag" 2>/dev/null | cut -d'@' -f2)"
  [ -n "$expected" ] && [ -n "$actual" ] || die "Could not read published/local image digest for tag '$tag'; refusing to start an unverified image"
  [ "$actual" = "$expected" ] || die "Image digest mismatch for ghcr.io/luizrabelo/artex:$tag (expected $expected, got $actual); refusing to start. The tag may have been re-pointed — investigate before retrying."
  ok "Image digest verified for ghcr.io/luizrabelo/artex:$tag ($actual)"
}
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

# ── Docker detection / automatic installation ────
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "Docker and Docker Compose detected"; return
  fi
  warn "Docker / Docker Compose not found"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask 'Install Docker automatically? (y/n)' y)" = y ]; then
        # Download first and confirm before executing (audit S1): never pipe a
        # remote script straight into sh. The download must match the pinned
        # SHA-256 (fail closed on mismatch); the temp file path is shown so
        # the script can be inspected (less) before consenting.
        local docker_script; docker_script="$(mktemp)"
        curl -fsSL https://get.docker.com -o "$docker_script" || { rm -f "$docker_script"; die "Failed to download the Docker install script"; }
        info "Downloaded Docker install script to $docker_script"
        info "SHA-256: $(sha256sum "$docker_script" | cut -d' ' -f1)"
        if ! verify_docker_script "$docker_script"; then
          rm -f "$docker_script"
          die "SHA-256 mismatch for get.docker.com (expected pin $DOCKER_SCRIPT_SHA256); refusing to execute. If Docker rotated the script, review it manually and update the pin in install.sh."
        fi
        if [ "$(ask 'Execute the downloaded Docker install script? (y/n)' n)" != y ]; then
          rm -f "$docker_script"
          die "Skipped. Install Docker manually and re-run ./install.sh"
        fi
        sh "$docker_script"
        rm -f "$docker_script"
        sudo usermod -aG docker "$USER" || true
        ok "Docker installed (log out and back in to use Docker without sudo)"
      else
        die "Please install Docker manually and try again"
      fi ;;
    Darwin) die "Install Docker Desktop on macOS: https://www.docker.com/products/docker-desktop/" ;;
    *)      die "Please install Docker manually and try again" ;;
  esac
}

# ── 1) Docker deployment ─────────────────────────
install_docker(){
  ensure_docker
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local pw key
    pw="$(ask_secret 'Postgres password (press Enter to generate randomly)' "$(rand)")"
    key="$(ask_secret 'ANTHROPIC_API_KEY (optional; configure later in the UI)' '')"
    sed -i.bak "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(sed_escape "$pw")|" .env
    sed -i.bak "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=$(sed_escape "$key")|" .env
    rm -f .env.bak
    chmod 600 .env || true
    ok "Generated .env (POSTGRES_PASSWORD is set)"
  else
    info "Using existing .env"
  fi
  info "Pulling images and starting services…"
  docker compose pull || true
  local artex_tag="latest"
  if [ -f .env ]; then
    local t; t="$(grep '^ARTEX_TAG=' .env | tail -n 1 | cut -d= -f2 | tr -d '[:space:]')"
    [ -n "$t" ] && artex_tag="$t"
  fi
  verify_artex_image_digest "$artex_tag"
  docker compose up -d
  ok "Started → http://localhost:8787"
  info "View logs: docker compose logs -f artex"
}

# ── 2) Build and run locally ─────────────────────
install_local(){
  echo "Database setup:"
  echo "  1) Connect to an existing PostgreSQL server"
  echo "  2) Start PostgreSQL with Docker (requires Docker)"
  case "$(ask 'Select an option' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask_secret 'Postgres password (press Enter to generate randomly)' "$(rand)")"
      docker run -d --name artex-pg -p 127.0.0.1:5432:5432 \
        -e POSTGRES_USER=artex -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=artex \
        -v artex-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=artex DB_PASS="$pw" DB_NAME=artex DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'Database host' 127.0.0.1)"
      DB_PORT="$(ask 'Port' 5432)"
      DB_USER="$(ask 'Username' artex)"
      DB_PASS="$(ask_secret 'Password' '')"
      DB_NAME="$(ask 'Database name' artex)"
      # Plaintext defaults are acceptable only for a loopback database. For a
      # remote host, require TLS so the generated config passes startup checks.
      local ssl_default=disable
      case "$DB_HOST" in
        127.*|localhost|::1) ;;
        *) ssl_default=require ;;
      esac
      DB_SSL="$(ask 'sslmode (disable/require)' "$ssl_default")" ;;
  esac

  # Generate config.json. Values are JSON-escaped (see json_escape); the port
  # must stay a bare JSON number, so non-numeric input falls back to 5432.
  case "$DB_PORT" in
    ''|*[!0-9]*) warn "Invalid port '$DB_PORT'; using 5432"; DB_PORT=5432 ;;
  esac
  cat > config.json <<JSON
{
  "database": {
    "host": "$(json_escape "$DB_HOST")",
    "port": ${DB_PORT},
    "user": "$(json_escape "$DB_USER")",
    "password": "$(json_escape "$DB_PASS")",
    "dbname": "$(json_escape "$DB_NAME")",
    "sslmode": "$(json_escape "$DB_SSL")"
  }
}
JSON
  chmod 600 config.json || true
  ok "Generated config.json"

  # Check for Go.
  command -v go >/dev/null 2>&1 || die "Go not found. Install Go (>=1.26): https://go.dev/dl/"
  ok "Go: $(go version)"

  # Node.js is required to generate the static assets for the embedded frontend.
  if command -v npm >/dev/null 2>&1; then
    info "Building frontend static assets…"
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Building the single binary with the frontend embedded…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
  else
    warn "npm not found: building the backend without the embedded frontend (run the frontend separately with npm run dev)"
    CGO_ENABLED=0 go build -o artex ./cmd/artex
  fi
  ok "Build complete → ./artex"

  info "Starting… (press Ctrl-C to exit)"
  ./artex -addr 127.0.0.1:8787
}

echo "=============================="
echo "  ARTEX Installer"
echo "  1) Docker deployment"
echo "  2) Run locally (build with Go)"
echo "=============================="
case "$(ask 'Select an option' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "Invalid selection" ;;
esac
