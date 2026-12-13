#!/usr/bin/env bash
# =============================================================================
# ARTEX administrator password reset script
#
# The login username is fixed as ARTEX. The password's bcrypt hash is stored under the
# auth.password_hash key in the database settings table. After connecting to the database,
# this script uses pgcrypto to generate a bcrypt hash in the database and write it to that key.
# This is fully compatible with backend login verification (golang.org/x/crypto/bcrypt).
#
# Deployment modes:
#   local (default) — Connect directly to the database from the host using psql. Connection
#                     details are resolved in this order:
#                     command-line arguments > $ARTEX_PG_DSN > database.* in config.json
#                     (a connection string is NEVER accepted in argv or printed: it may
#                     embed credentials, so it is normalized to PG* env fields first)
#   docker         — Run psql inside the postgres container using `docker compose exec`
#                    (or `docker exec`). Compose does not expose port 5432 to the host by default.
#
# Usage examples:
#   ./reset-password.sh                          # Local; read config.json/environment and prompt for a new password
#   ./reset-password.sh -p 'NewPass!'            # Local; provide the new password directly
#   ARTEX_PG_DSN=postgres://u:p@h:5432/artex ./reset-password.sh
#   PGPASSWORD=pass ./reset-password.sh -H 127.0.0.1 -P 5433 -U autopentest -d artex
#   ./reset-password.sh -m docker                # Docker deployment (read POSTGRES_* from .env)
#   ./reset-password.sh -m docker -c pg-container-name --exec docker
#
# Security: The new ARTEX password is passed through an environment variable and psql \getenv
# (not included in the process argv) and automatically escaped using :'var' (to prevent SQL
# injection). The database password is passed through PGPASSWORD and likewise omitted from argv.
# Connection strings are only ever read from the environment or config.json — never from argv —
# and never echoed: diagnostics show user@host:port/db only.
# =============================================================================
set -euo pipefail

PASS_KEY="auth.password_hash"
BCRYPT_COST=10

MODE=""            # local | docker (empty = auto-detect)
DSN=""
HOST="" PORT="" USER="" DBPASS="" DBNAME="" SSLMODE=""
CONFIG=""
CONTAINER=""       # postgres service/container name in Docker mode (default: postgres)
EXEC_KIND=""       # compose | docker (exec method in Docker mode; empty = auto-detect)
NEWPASS=""
ASSUME_YES=0

die() { echo "Error: $*" >&2; exit 1; }
info() { echo "· $*" >&2; }

usage() { sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

# ---- Parse arguments --------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -m|--mode)        MODE="${2:-}"; shift 2 ;;
    --dsn)            die "--dsn was removed: a connection string in argv exposes the database password in ps output. Set ARTEX_PG_DSN in the environment or database.dsn in config.json instead" ;;
    -H|--host)        HOST="${2:-}"; shift 2 ;;
    -P|--port)        PORT="${2:-}"; shift 2 ;;
    -U|--user)        USER="${2:-}"; shift 2 ;;
    -W|--db-password) die "-W/--db-password was removed: it exposes the database password in argv. Export PGPASSWORD or set database.password in config.json instead" ;;
    -d|--dbname)      DBNAME="${2:-}"; shift 2 ;;
    --sslmode)        SSLMODE="${2:-}"; shift 2 ;;
    --config)         CONFIG="${2:-}"; shift 2 ;;
    -c|--container)   CONTAINER="${2:-}"; shift 2 ;;
    --exec)           EXEC_KIND="${2:-}"; shift 2 ;;
    -p|--new-password) NEWPASS="${2:-}"; shift 2 ;;
    -y|--yes)         ASSUME_YES=1; shift ;;
    -h|--help)        usage ;;
    *) die "Unknown argument: $1 (use -h for usage)" ;;
  esac
done

# ---- Read database.* from config.json (local mode only, when no connection is specified) ----
# Prefer parsing with python3; fall back to grep if python3 is unavailable (config.json uses
# a regular, field-based format).
read_config_json() {
  local path="$1"
  [[ -f "$path" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$path" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1])).get("database", {})
except Exception:
    sys.exit(1)
# Accept either a DSN or individual fields.
if d.get("dsn"):
    print("DSN\t" + d["dsn"]); sys.exit(0)
for k in ("host","port","user","password","dbname","sslmode"):
    if d.get(k) is not None:
        print(k.upper() + "\t" + str(d[k]))
PY
  else
    # Minimal fallback: grep each key (values must be strings or numbers).
    local k
    for k in host port user password dbname sslmode; do
      local v
      v=$(grep -oE "\"$k\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+)" "$path" 2>/dev/null \
            | head -1 | sed -E "s/.*:[[:space:]]*//; s/^\"//; s/\"$//") || true
      [[ -n "$v" ]] && echo -e "${k^^}\t$v"
    done
  fi
}

apply_config_fields() {
  local line key val
  while IFS=$'\t' read -r key val; do
    [[ -z "$key" ]] && continue
    case "$key" in
      DSN)      [[ -z "$DSN" ]] && DSN="$val" ;;
      HOST)     [[ -z "$HOST" ]] && HOST="$val" ;;
      PORT)     [[ -z "$PORT" ]] && PORT="$val" ;;
      USER)     [[ -z "$USER" ]] && USER="$val" ;;
      PASSWORD) [[ -z "$DBPASS" ]] && DBPASS="$val" ;;
      DBNAME)   [[ -z "$DBNAME" ]] && DBNAME="$val" ;;
      SSLMODE)  [[ -z "$SSLMODE" ]] && SSLMODE="$val" ;;
    esac
  done
}

# ---- Connection-string parsing (local mode) ---------------------------------
# A DSN from $ARTEX_PG_DSN or config.json may embed credentials, so it is
# normalized into individual fields BEFORE psql runs: psql is invoked with
# plain -h/-p/-U/-d and the password only via PGPASSWORD — no connection
# string (and no secret) ever reaches argv or the logs. Supports the URI form
# (postgres://user:pass@host:port/db?sslmode=...) and the keyword/value form
# (host=... user=... password='...' ...). Results land in DSN_HOST, DSN_PORT,
# DSN_USER, DSN_PASSWORD, DSN_DBNAME, DSN_SSLMODE (empty = absent).
# ---- begin DSN parsing (extracted by reset-password-test.sh) ----
uri_decode() {
  # Percent-decode a URI component. Backslashes are doubled first so a literal
  # backslash in the value survives printf '%b'; '+' stays literal (userinfo
  # is not form encoding).
  local v="$1"
  v="${v//\\/\\\\}"
  v="${v//%/\\x}"
  printf '%b' "$v"
}

kv_unescape() {
  # Undo libpq quoted-value escapes (\' and \\) left-to-right.
  local v="$1" out="" c next
  local i=0 n=${#v}
  while [[ $i -lt $n ]]; do
    c="${v:i:1}"
    if [[ "$c" == "\\" && $((i+1)) -lt $n ]]; then
      next="${v:i+1:1}"
      if [[ "$next" == "'" || "$next" == "\\" ]]; then
        out+="$next"; i=$((i+2)); continue
      fi
    fi
    out+="$c"; i=$((i+1))
  done
  printf '%s' "$out"
}

dsn_kv_value() {
  # $1 = conninfo, $2 = key. Prints the unescaped value, or nothing.
  # Parsed by string surgery (not regex): the conninfo is space-padded so
  # " key=" is an unambiguous boundary, and a quoted value is read until its
  # closing quote. (Regexes with a literal quote break older bash parsers.)
  local conn=" $1 " key="$2" rest="" v="" inner="" c=""
  case "$conn" in
    *" $key="*) ;;
    *) return 0 ;;
  esac
  rest="${conn#* $key=}"
  if [[ "${rest:0:1}" == "'" ]]; then
    # Quoted value: collect the raw contents (escapes kept), then unescape.
    inner="${rest:1}"
    local i=0 n=${#inner}
    while [[ $i -lt $n ]]; do
      c="${inner:i:1}"
      if [[ "$c" == "\\" && $((i+1)) -lt $n ]]; then
        v+="$c${inner:i+1:1}"; i=$((i+2)); continue
      fi
      [[ "$c" == "'" ]] && break
      v+="$c"; i=$((i+1))
    done
    kv_unescape "$v"
  else
    v="${rest%%[[:space:]]*}"
    printf '%s' "$v"
  fi
}

parse_dsn_to_fields() {
  # $1 = connection string. Returns 0 on success (fields in DSN_* globals).
  local conn="$1"
  DSN_HOST="" DSN_PORT="" DSN_USER="" DSN_PASSWORD="" DSN_DBNAME="" DSN_SSLMODE=""
  if [[ "$conn" =~ ^[a-zA-Z_][a-zA-Z0-9_]*= ]]; then
    # keyword/value form
    DSN_HOST=$(dsn_kv_value "$conn" host)
    DSN_PORT=$(dsn_kv_value "$conn" port)
    DSN_USER=$(dsn_kv_value "$conn" user)
    DSN_PASSWORD=$(dsn_kv_value "$conn" password)
    DSN_DBNAME=$(dsn_kv_value "$conn" dbname)
    DSN_SSLMODE=$(dsn_kv_value "$conn" sslmode)
    [[ -n "$DSN_HOST$DSN_PORT$DSN_USER$DSN_DBNAME" ]] || return 1
    return 0
  fi
  # URI form: postgres://[user[:password]@]host[:port][/dbname][?query]
  if [[ "$conn" =~ ^[Pp]ostgres(ql)?://(([^@/]*)@)?([^/:?]*)?(:([0-9]+))?(/([^?]*))?(\?(.*))?$ ]]; then
    local userinfo="${BASH_REMATCH[3]}" host="${BASH_REMATCH[4]}" port="${BASH_REMATCH[6]}" db="${BASH_REMATCH[8]}" query="${BASH_REMATCH[10]}"
    if [[ "$userinfo" == *":"* ]]; then
      DSN_USER=$(uri_decode "${userinfo%%:*}")
      DSN_PASSWORD=$(uri_decode "${userinfo#*:}")
    elif [[ -n "$userinfo" ]]; then
      DSN_USER=$(uri_decode "$userinfo")
    fi
    DSN_HOST="$host"
    DSN_PORT="$port"
    DSN_DBNAME=$(uri_decode "$db")
    if [[ "$query" =~ (^|[\\?&])sslmode=([^\\?&]+) ]]; then
      DSN_SSLMODE="${BASH_REMATCH[2]}"
    fi
    [[ -n "$DSN_HOST$DSN_PORT$DSN_USER$DSN_DBNAME" ]] || return 1
    return 0
  fi
  return 1
}
# ---- end DSN parsing ----

# ---- Detect mode automatically --------------------------------------------
if [[ -z "$MODE" ]]; then
  if [[ -n "$DSN$HOST$USER$DBNAME" || -n "${ARTEX_PG_DSN:-}" || -f "${CONFIG:-config.json}" ]]; then
    MODE="local"
  elif command -v docker >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
    MODE="docker"
  else
    MODE="local"
  fi
fi
info "Deployment mode: $MODE"

# ---- Get new password -------------------------------------------------------
if [[ -z "$NEWPASS" ]]; then
  read -r -s -p "Enter the new password (username is fixed as ARTEX): " NEWPASS; echo >&2
  [[ -n "$NEWPASS" ]] || die "Password cannot be empty"
  read -r -s -p "Enter it again to confirm: " NEWPASS2; echo >&2
  [[ "$NEWPASS" == "$NEWPASS2" ]] || die "The passwords do not match"
fi
[[ -n "$NEWPASS" ]] || die "Password cannot be empty"

# Pass the password to psql through an environment variable (\getenv reads it; it is not in argv/ps).
export ARTEX_RESET_NEWPASS="$NEWPASS"

# Generate bcrypt and upsert it in the database; :'newpw' escapes the password automatically.
# CREATE EXTENSION is idempotent. This fails if the database role cannot create extensions
# (see the error handling below).
SQL=$(cat <<SQL
\\set ON_ERROR_STOP on
\\getenv newpw ARTEX_RESET_NEWPASS
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO settings(key, value)
VALUES ('$PASS_KEY', crypt(:'newpw', gen_salt('bf', $BCRYPT_COST)))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
SQL
)

# ---- Execute ---------------------------------------------------------------
if [[ "$MODE" == "local" ]]; then
  # Connection priority: command line > --dsn/$ARTEX_PG_DSN > config.json
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    [[ -n "${ARTEX_PG_DSN:-}" ]] && DSN="$ARTEX_PG_DSN"
  fi
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    cfg="${CONFIG:-config.json}"
    if [[ -f "$cfg" ]]; then
      info "Reading database configuration from $cfg"
      apply_config_fields < <(read_config_json "$cfg")
    fi
  fi

  command -v psql >/dev/null 2>&1 || die "psql not found on this host (install postgresql-client or use -m docker)"

  # Normalize a connection string (env/config only — never argv) into fields.
  # Explicit fields (CLI/config) keep priority; the DSN fills the gaps. From
  # here on, psql sees only -h/-p/-U/-d plus PGPASSWORD/PGSSLMODE in the
  # environment: no secret in argv, and the target line shows no password.
  if [[ -n "$DSN" ]]; then
    parse_dsn_to_fields "$DSN" || die "Could not parse the database connection string from the environment/config; expected a postgres:// URI or keyword=value pairs"
    HOST="${HOST:-$DSN_HOST}"; PORT="${PORT:-$DSN_PORT}"; USER="${USER:-$DSN_USER}"
    DBPASS="${DBPASS:-$DSN_PASSWORD}"; DBNAME="${DBNAME:-$DSN_DBNAME}"; SSLMODE="${SSLMODE:-$DSN_SSLMODE}"
    unset DSN_HOST DSN_PORT DSN_USER DSN_PASSWORD DSN_DBNAME DSN_SSLMODE
  fi

  [[ -n "$USER"   ]] || die "Database username (-U) or a valid config.json/DSN is required"
  [[ -n "$DBNAME" ]] || die "Database name (-d) or a valid config.json/DSN is required"
  HOST="${HOST:-127.0.0.1}"; PORT="${PORT:-5432}"; SSLMODE="${SSLMODE:-disable}"
  declare -a PSQL_ARGS=(-h "$HOST" -p "$PORT" -U "$USER" -d "$DBNAME")
  [[ -n "$SSLMODE" ]] && export PGSSLMODE="$SSLMODE"
  [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
  target="$USER@$HOST:$PORT/$DBNAME"

  info "Target database: $target"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "Reset the ARTEX password in this database? [y/N] " ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "Cancelled"
  fi

  if ! printf '%s\n' "$SQL" | psql "${PSQL_ARGS[@]}" -v ON_ERROR_STOP=1 -q >/dev/null; then
    die "Write failed. If pgcrypto is missing or permission is denied, use a role that can create extensions or run CREATE EXTENSION pgcrypto manually first."
  fi

else
  # ---- docker ----
  command -v docker >/dev/null 2>&1 || die "docker not found"
  CONTAINER="${CONTAINER:-postgres}"

  # Select the exec method: prefer docker compose exec (service name), otherwise docker exec (container name).
  if [[ -z "$EXEC_KIND" ]]; then
    if docker compose version >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
      EXEC_KIND="compose"
    else
      EXEC_KIND="docker"
    fi
  fi

  # Credentials for psql in the container: prefer command-line values, then POSTGRES_* in .env,
  # then fall back to the Compose defaults (artex).
  # Parse .env WITHOUT sourcing it (audit S2): sourcing executes arbitrary
  # code from a tampered .env and exports every key to child processes. Only
  # the POSTGRES_* keys below are read, as plain data (optional surrounding
  # quotes stripped; values may contain '=').
  if [[ -f .env ]]; then
    while IFS='=' read -r env_key env_val || [[ -n "$env_key" ]]; do
      env_key="${env_key#"${env_key%%[![:space:]]*}"}"; env_key="${env_key%"${env_key##*[![:space:]]}"}"
      case "$env_key" in
        "export POSTGRES_USER"|POSTGRES_USER) env_key="POSTGRES_USER" ;;
        "export POSTGRES_DB"|POSTGRES_DB) env_key="POSTGRES_DB" ;;
        "export POSTGRES_PASSWORD"|POSTGRES_PASSWORD) env_key="POSTGRES_PASSWORD" ;;
        *) continue ;;
      esac
      env_val="${env_val#"${env_val%%[![:space:]]*}"}"; env_val="${env_val%"${env_val##*[![:space:]]}"}"
      if [[ ${#env_val} -ge 2 ]]; then
        case "$env_val" in
          \"*\") env_val="${env_val:1:-1}" ;;
          \'*\') env_val="${env_val:1:-1}" ;;
        esac
      fi
      printf -v "$env_key" '%s' "$env_val"
    done < .env
  fi
  DUSER="${USER:-${POSTGRES_USER:-artex}}"
  DNAME="${DBNAME:-${POSTGRES_DB:-artex}}"
  [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
  [[ -z "${PGPASSWORD:-}" && -n "${POSTGRES_PASSWORD:-}" ]] && export PGPASSWORD="$POSTGRES_PASSWORD"

  info "Target: psql -U $DUSER -d $DNAME in container $CONTAINER (exec=$EXEC_KIND)"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "Reset the ARTEX password in this container database? [y/N] " ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "Cancelled"
  fi

  # -e passes only variable names, inheriting their values from the current environment;
  # passwords do not appear in the docker command argv.
  declare -a EXEC_CMD
  if [[ "$EXEC_KIND" == "compose" ]]; then
    EXEC_CMD=(docker compose exec -T -e ARTEX_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  else
    EXEC_CMD=(docker exec -i -e ARTEX_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  fi

  if ! printf '%s\n' "$SQL" | "${EXEC_CMD[@]}" >/dev/null; then
    die "Write failed. Check the container name (-c), database credentials (POSTGRES_* in .env), and that the role can use pgcrypto."
  fi
fi

unset ARTEX_RESET_NEWPASS
echo "✓ ARTEX administrator password reset. Sign in with username ARTEX and the new password (no service restart required)."
