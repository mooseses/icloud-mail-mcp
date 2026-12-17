#!/bin/sh
# Build the image and test it WITHOUT iCloud credentials:
#   phase 1 (no sign-in layer): the 5 read tools list over /mcp from localhost,
#            send_email is absent while sending is off, a wrong Host gets 421
#   phase 2 (sign-in layer on, throwaway passphrase): /mcp without a token gets
#            401, and the full OAuth flow (scripts/oauth-local-test.py) passes
# Then stop and remove the test container. Needs docker access (e.g. sudo).
#
# Every step has a timeout and reports its own errors. If something fails,
# the container state and logs are printed BEFORE the container is removed.
# Set KEEP_ON_FAIL=1 to leave a failed container in place for inspection.
set -u
cd "$(dirname "$0")/.." || exit 1

NAME=icloud-mail-mcp-smoketest
IMAGE=icloud-mail-mcp:latest
PORT=${SMOKE_PORT:-18765}   # not 8765, so it can run beside the real server
KEEP_ON_FAIL=${KEEP_ON_FAIL:-0}
H1='Content-Type: application/json'
H2='Accept: application/json, text/event-stream'
CURL="curl -sS --connect-timeout 2 --max-time 5"
FAIL=0
STARTED=0
VOL=icloud-mail-mcp-smoketest-data
VOL_CREATED=0

diagnose() {
  echo "---- diagnostics ----"
  echo "# docker ps -a (name=$NAME)"
  timeout 20 docker ps -a --no-trunc --filter "name=^${NAME}\$" \
    --format '{{.ID}}  {{.Status}}  {{.Command}}' 2>&1
  echo "# container state"
  timeout 20 docker inspect --format \
    'Status={{.State.Status}} ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}} StartedAt={{.State.StartedAt}} FinishedAt={{.State.FinishedAt}}' \
    "$NAME" 2>&1
  echo "# data directory as seen by the container"
  timeout 20 docker exec "$NAME" sh -c 'id; ls -ld /app/data; grep " /app/data " /proc/mounts' 2>&1
  echo "# docker logs (last 100 lines)"
  timeout 20 docker logs --tail 100 "$NAME" 2>&1
  echo "---- end diagnostics ----"
}

cleanup() {
  status=$?
  trap - EXIT INT TERM HUP
  if [ "$STARTED" = 1 ]; then
    if [ "$status" != 0 ]; then
      diagnose
      if [ "$KEEP_ON_FAIL" = 1 ]; then
        echo "Leaving container $NAME in place (KEEP_ON_FAIL=1). Remove it with: docker rm -f $NAME"
        exit "$status"
      fi
    fi
    echo "== removing test container"
    timeout 30 docker rm -f "$NAME" >/dev/null 2>&1 || echo "WARN: could not remove $NAME"
  fi
  if [ "$VOL_CREATED" = 1 ] && ! { [ "$status" != 0 ] && [ "$KEEP_ON_FAIL" = 1 ]; }; then
    timeout 30 docker volume rm "$VOL" >/dev/null 2>&1 || echo "WARN: could not remove volume $VOL"
  fi
  exit "$status"
}
on_signal() { echo; echo "INTERRUPTED by signal $1"; exit 130; }
trap cleanup EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM
trap 'on_signal HUP' HUP

die() { echo "FAIL: $*"; exit 1; }

echo "== docker compose build"
if ! timeout 900 docker compose build; then
  # Older compose versions refuse to load the file while .env is missing.
  echo "compose build failed (missing .env?); falling back to docker build with the same tag"
  timeout 900 docker build -t "$IMAGE" . || die "docker build failed (exit $?)"
fi

echo "== removing any old test container"
timeout 30 docker rm -f "$NAME" >/dev/null 2>&1

# start_container [extra docker run args...]: start the test container and
# wait until it answers on 127.0.0.1:$PORT.
start_container() {
  set -- docker run -d --name "$NAME" -p "127.0.0.1:$PORT:8765" \
    --read-only --tmpfs /tmp:size=16m --memory 128m \
    --cap-drop ALL --security-opt no-new-privileges:true "$@" "$IMAGE"
  echo "+ $*"
  RUN_OUT=$(timeout 120 "$@" 2>&1); RUN_RC=$?
  STARTED=1   # from here on, cleanup prints diagnostics on failure
  echo "$RUN_OUT"
  if [ "$RUN_RC" = 124 ]; then
    die "docker run did not return within 120 s"
  elif [ "$RUN_RC" != 0 ]; then
    die "docker run failed (exit $RUN_RC); its output is shown above"
  fi
  wait_for_server
}

wait_for_server() {
echo "== waiting for the server on 127.0.0.1:$PORT (max 30 s)"
i=0
while :; do
  STATE=$(timeout 20 docker inspect --format '{{.State.Status}}' "$NAME" 2>&1)
  if [ "$STATE" != running ]; then
    die "container is not running (state: $STATE)"
  fi
  CODE=$($CURL -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/mcp" 2>/dev/null)
  case "$CODE" in
    000|"") ;;                       # not reachable yet
    *) echo "server answered (HTTP $CODE) after ~$((i / 2)) s"; break ;;
  esac
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then
    echo "last curl attempt:"
    $CURL -o /dev/null "http://127.0.0.1:$PORT/mcp" 2>&1
    die "server did not answer within 30 s"
  fi
  sleep 0.5
done
}

echo "== phase 1: start (no credentials, no sign-in layer, same limits as compose)"
start_container

echo "== tools/list from localhost"
OUT=$($CURL -H "$H1" -H "$H2" "http://localhost:$PORT/mcp" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' 2>&1) || echo "curl error: $OUT"
for t in list_mailboxes search_messages read_message read_attachment account_status; do
  if echo "$OUT" | grep -q "\"name\":\"$t\""; then echo "PASS tool $t"; else echo "FAIL tool $t"; FAIL=1; fi
done
if echo "$OUT" | grep -q '"name":"send_email"'; then
  echo "FAIL send_email is listed although SEND_ENABLED is off"; FAIL=1
else
  echo "PASS send_email is not listed while sending is off"
fi
if echo "$OUT" | grep -q -e '"name":"update_draft"' -e '"name":"delete_messages"'; then
  echo "FAIL update_draft/delete_messages listed although MODIFY_ENABLED is off"; FAIL=1
else
  echo "PASS update_draft/delete_messages are not listed while MODIFY_ENABLED is off"
fi
[ "$FAIL" = 0 ] || echo "response was: $(echo "$OUT" | head -c 500)"

echo "== wrong Host header"
CODE=$($CURL -o /dev/null -w '%{http_code}' -H "$H1" -H "$H2" -H "Host: evil.example" \
  "http://127.0.0.1:$PORT/mcp" -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' 2>&1)
if [ "$CODE" = 421 ]; then echo "PASS wrong Host -> 421"; else echo "FAIL wrong Host -> $CODE"; FAIL=1; fi

echo "== container user / startup log"
timeout 20 docker exec "$NAME" id 2>&1
timeout 20 docker logs "$NAME" 2>&1 | grep -E "Starting|Rejected"

echo "== phase 2: sign-in layer with a throwaway passphrase"
timeout 30 docker rm -f "$NAME" >/dev/null 2>&1
STARTED=0
TESTPW="smoke-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
HASH=$(printf '%s\n' "$TESTPW" | timeout 60 docker run --rm -i "$IMAGE" python server.py hash-password --stdin 2>&1) \
  || die "hash-password failed: $HASH"
case "$HASH" in scrypt:*) echo "PASS hash-password works in the image" ;; *) die "unexpected hash output: $HASH" ;; esac
# A fresh named volume is filled from the image's /app/data on first mount,
# including its owner (uid 10001), so the container user can write to it.
timeout 30 docker volume rm "$VOL" >/dev/null 2>&1
timeout 30 docker volume create "$VOL" >/dev/null || die "docker volume create failed"
VOL_CREATED=1
start_container -v "$VOL:/app/data" \
  -e OAUTH_ISSUER_URL="http://localhost:$PORT" -e OWNER_PASSWORD_HASH="$HASH"
CODE=$($CURL -o /dev/null -w '%{http_code}' -H "$H1" -H "$H2" "http://127.0.0.1:$PORT/mcp" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/list"}' 2>&1)
if [ "$CODE" = 401 ]; then echo "PASS /mcp without token -> 401"; else echo "FAIL /mcp without token -> $CODE"; FAIL=1; fi
echo "== data directory inside the container"
timeout 20 docker exec "$NAME" sh -c 'id; ls -ld /app/data; t=/app/data/.smoke-write && : > "$t" && rm "$t" && echo "write test: ok"' 2>&1 \
  || { echo "FAIL /app/data is not writable by the container user"; FAIL=1; }
echo "== OAuth flow (scripts/oauth-local-test.py)"
if printf '%s\n' "$TESTPW" | timeout 120 python3 scripts/oauth-local-test.py --check-wrong-passphrase \
     --base "http://127.0.0.1:$PORT" --passphrase-stdin; then
  echo "PASS OAuth flow"
else
  echo "FAIL OAuth flow"; FAIL=1
fi

if [ "$FAIL" = 0 ]; then
  echo "ALL PASS"
  exit 0
fi
echo "SOME CHECKS FAILED"
exit 1
