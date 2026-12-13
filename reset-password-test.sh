#!/usr/bin/env bash
# Regression tests for reset-password.sh credential handling (audit finding H11):
# a database connection string or password must never reach argv or the logs.
# The DSN parser is extracted from reset-password.sh and exercised directly;
# static greps then pin the no-argv/no-echo constructions so they cannot creep
# back. Runs without a database:  bash reset-password-test.sh
set -uo pipefail
cd "$(dirname "$0")" || exit 1
FAIL=0

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
awk '/^# ---- begin DSN parsing/,/^# ---- end DSN parsing/' reset-password.sh > "$TMP/parser.sh"
grep -q "parse_dsn_to_fields" "$TMP/parser.sh" || { echo "FAIL - parser block not found in reset-password.sh"; exit 1; }
# shellcheck disable=SC1090
source "$TMP/parser.sh"

expect() { # name, conninfo, HOST PORT USER PASSWORD DBNAME SSLMODE
  local name="$1" conn="$2"; shift 2
  if ! parse_dsn_to_fields "$conn"; then
    echo "FAIL - $name: parse_dsn_to_fields returned error"; FAIL=1; return
  fi
  local got="$DSN_HOST|$DSN_PORT|$DSN_USER|$DSN_PASSWORD|$DSN_DBNAME|$DSN_SSLMODE"
  local want="$1|$2|$3|$4|$5|$6"
  if [[ "$got" == "$want" ]]; then
    echo "ok - $name"
  else
    echo "FAIL - $name: got [$got] want [$want]"; FAIL=1
  fi
}

expect "uri-full" \
  'postgres://alice:s3cret@db.example.com:5433/appdb?sslmode=require' \
  "db.example.com" "5433" "alice" "s3cret" "appdb" "require"
expect "uri-encoded-password" \
  'postgresql://bob:p%40ss%3Aword@127.0.0.1:5432/shop' \
  "127.0.0.1" "5432" "bob" "p@ss:word" "shop" ""
expect "uri-no-password-no-port" \
  'postgres://carol@localhost/mydb' \
  "localhost" "" "carol" "" "mydb" ""
expect "uri-no-userinfo" \
  'postgres://dbhost:5432/plain' \
  "dbhost" "5432" "" "" "plain" ""
expect "kv-bare" \
  'host=kvhost port=5444 user=dave password=hunter2 dbname=kvdb sslmode=verify-full' \
  "kvhost" "5444" "dave" "hunter2" "kvdb" "verify-full"
expect "kv-quoted" \
  "host='spaced host' user='o\\'neil' password='p a\\\\ss' dbname=quotedb" \
  "spaced host" "" "o'neil" 'p a\ss' "quotedb" ""

# Unparseable input must be rejected (the caller dies with an actionable hint).
if parse_dsn_to_fields 'not-a-conninfo'; then echo "FAIL - garbage parses"; FAIL=1; else echo "ok - garbage rejected"; fi
if parse_dsn_to_fields 'postgres://'; then echo "FAIL - empty uri parses"; FAIL=1; else echo "ok - empty uri rejected"; fi

# Static regressions: the secret-bearing constructions must not reappear.
check_absent() { # name, grep args...
  local name="$1"; shift
  if grep -Eq "$@" reset-password.sh; then
    echo "FAIL - $name"; FAIL=1
  else
    echo "ok - $name"
  fi
}
check_absent "--dsn must not be accepted from argv" -- '--dsn\)[[:space:]]*DSN='
check_absent "DB password must not be accepted from argv (-W)" -- 'DBPASS="\$\{2'
check_absent "connection string must never be assigned to the displayed target" -- 'target="\$DSN"'
check_absent "connection string must never be echoed" -- '(info|echo)[^#]*\$DSN'
check_absent "psql must never be invoked with the raw connection string" -- 'PSQL_ARGS=\("\$DSN"\)'

if [[ $FAIL -ne 0 ]]; then
  echo "reset-password tests FAILED"
  exit 1
fi
echo "all reset-password tests passed"
