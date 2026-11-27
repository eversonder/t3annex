#!/bin/bash
# Runs inside the stage 0 container as the unprivileged `agent` user.
# Prints PASS/FAIL/INFO lines only. Never prints a session token: values are kept in variables and
# only their length or a yes/no about them is reported.
set -u
ISSUE=/stage0/issue_session.sh   # the exact ISSUE_SESSION text from src/t3.rs
PORT=3773
URL="http://127.0.0.1:$PORT"
D="$HOME/.annex-t3"
pass=0 fail=0
ok()   { echo "PASS $1 $2"; pass=$((pass+1)); }
bad()  { echo "FAIL $1 $2"; fail=$((fail+1)); }
info() { echo "INFO $1 $2"; }
check() { local id=$1 desc=$2; shift 2; if "$@"; then ok "$id" "$desc"; else bad "$id" "$desc"; fi; }

code() { # code <token-or-empty> <method> <path>
  local auth=()
  [ -n "$1" ] && auth=(-H "Authorization: Bearer $1")
  curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X "$2" "${auth[@]}" "$URL$3"
}
# Polls until the token gets 200 or 15 s pass; echoes the last code seen and how long it took.
ready() { local c=000; for i in $(seq 1 30); do c=$(code "$1" GET /api/projects); [ "$c" = 200 ] && { echo "200 after ~$((i/2))s"; return 0; }; sleep 0.5; done; echo "$c after 15s"; return 1; }
listening() { ss -ltnH "sport = :$PORT" | awk '{print $4}'; }
wait_listen() { for _ in $(seq 1 60); do [ -n "$(listening)" ] && return 0; sleep 1; done; return 1; }
start() { sh /stage0/start_server.sh; }   # the exact START_SERVER text from src/t3.rs
stop()  { pkill -u "$(id -u)" -f '[t]3 serve' 2>/dev/null; for _ in $(seq 1 20); do [ -z "$(listening)" ] && return; sleep 0.5; done; }
issue() { # issue <var>: runs the shipped script, stores the token in <var>, sets ISSUE_OUT/ISSUE_RC
  ISSUE_OUT=$(sh "$ISSUE" 2>/tmp/issue.err); ISSUE_RC=$?
  if [ "$ISSUE_RC" -eq 0 ] && [ -f "$D/session" ]; then printf -v "$1" '%s' "$(cat "$D/session")"; rm -f "$D/session"; else printf -v "$1" ''; fi
}

echo "== install"
info 0.0 "installer sha256 $(cut -d' ' -f1 ~/install.sh.sha256)"
v=$(t3 --version 2>&1 | head -1)
info 0.1 "t3 --version: $v"
check 0.1 "headless install gives the pinned version 0.1.13" grep -q '0\.1\.13' <<<"$v"
if ! command -v t3 >/dev/null; then
  info 0.0 "install log tail: $(tail -c 400 ~/install.log | tr '\n' ' ')"
  echo "== stopping: T3 is not installed, later checks would be meaningless"; exit 1
fi

echo "== issue before the server ever started (0.5, 0.6, 0.7a)"
issue_out_check() {
  check 0.5 "issue script exits 0 ($1)" test "$ISSUE_RC" -eq 0
  [ "$ISSUE_RC" -ne 0 ] && info 0.5 "stderr: $(head -c 300 /tmp/issue.err | tr '\n' ' ')"
  check 0.5 "stdout is exactly \$HOME ($1)" test "$ISSUE_OUT" = "$HOME"
}
ISSUE_OUT=$(sh "$ISSUE" 2>/tmp/issue.err); ISSUE_RC=$?
issue_out_check "no server"
if [ -f "$D/session" ]; then
  check 0.6 "dir mode 700" test "$(stat -c %a "$D")" = 700
  check 0.6 "file mode 600" test "$(stat -c %a "$D/session")" = 600
  check 0.6 "no trailing newline" test "$(tail -c1 "$D/session" | od -An -c | tr -d ' ')" != '\n'
  n=$(wc -c <"$D/session"); info 0.6 "token length $n bytes"
  check 0.6 "1..4096 bytes" test "$n" -ge 1 -a "$n" -le 4096
  check 0.6 "printable ASCII only (what Secret accepts)" sh -c "! LC_ALL=C grep -q '[^!-~]' '$D/session'"
  T1=$(cat "$D/session"); rm -f "$D/session"
else
  bad 0.6 "session file was not created"; T1=''
fi

echo "== server: loopback, output, auth (0.2, 0.4, 0.8, 0.9)"
start
if wait_listen; then
  info 0.2 "listening on: $(listening | tr '\n' ' ')"
  check 0.2 "bound to 127.0.0.1 only" sh -c "! ss -ltnH 'sport = :$PORT' | awk '{print \$4}' | grep -qv '^127\.0\.0\.1:'"
else
  bad 0.2 "server never listened on $PORT"; info 0.2 "log: $(tail -c 400 "$D/server.log" | tr '\n' ' ')"
fi
sleep 2
check 0.4 "nothing under .annex-t3 holds the issued token" sh -c "[ -z '$T1' ] || ! grep -rqF -- '$T1' '$D'"
# T3's own program files under ~/.t3/runtime contain the text "Token:", so look for a real code.
check 0.4 "no pairing code or URL written to disk by the start command" sh -c "! grep -rqE --exclude-dir=runtime '/pair#token=[A-Za-z0-9]{6,}|^Token: [A-Za-z0-9]{6,}' '$D' '$HOME/.t3' 2>/dev/null"
check 0.8 "GET /api/projects with the token -> 200" test "$(code "$T1" GET /api/projects)" = 200
info 0.8 "no token -> $(code '' GET /api/projects); wrong token -> $(code 'not-a-real-token' GET /api/projects)"
check 0.8 "no token -> 401" test "$(code '' GET /api/projects)" = 401
check 0.8 "wrong token -> 401" test "$(code 'not-a-real-token' GET /api/projects)" = 401

ws() { # ws <query> [token]: HTTP status of a WebSocket upgrade on /ws
  local auth=(); [ -n "${2:-}" ] && auth=(-H "Authorization: Bearer $2")
  curl -s -o /dev/null -w '%{http_code}' --http1.1 --max-time 3 "${auth[@]}" \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "$URL/ws?orchestrationProtocol=2$1"
}
TICKET=$(curl -s --max-time 10 -X POST -H "Authorization: Bearer $T1" -H 'Content-Type: application/json' -d '{}' "$URL/api/auth/websocket-ticket" | jq -r '.. | strings? // empty' 2>/dev/null | awk 'length>20' | head -1)
check 0.9 "websocket ticket issued for the bearer" test -n "$TICKET"
check 0.9 "WS upgrade with ?wsTicket= -> 101" test "$(ws "&wsTicket=$TICKET")" = 101
check 0.9 "WS upgrade with bearer header -> 101" test "$(ws '' "$T1")" = 101
info 0.9 "WS upgrade with nothing -> $(ws '')"
check 0.9 "WS upgrade with nothing is refused" test "$(ws '')" != 101

echo "== issue while running, restart (0.7b, 0.10, 0.12)"
issue T2
check 0.7 "issue works while the server runs" test -n "$T2"
check 0.7 "a token issued while running is accepted" test "$(code "$T2" GET /api/projects)" = 200
start; start
sleep 3
check 0.12 "start command twice leaves one listening server" test "$(listening | wc -l)" = 1
check 0.12 "server outlives the shell that started it" test -n "$(listening)"
stop; start; wait_listen
r=$(ready "$T1"); info 0.10 "first request after listening: $r"
check 0.10 "token still accepted after a restart" test "${r%% *}" = 200
pkill -u "$(id -u)" -f '[t]3 serve'; sleep 10
info 0.16 "processes left 10s after SIGTERM: $(pgrep -u "$(id -u)" -fc '[t]3 serve')"
start; wait_listen
r=$(ready "$T1"); info 0.16 "after restart: $r"
check 0.16 "start command brings T3 back after it was stopped" test "${r%% *}" = 200

echo "== revocation (0.11)"
LIST=$(t3 auth session list --json 2>/dev/null)
info 0.11 "sessions listed: $(jq 'if type=="array" then length else (.sessions|length) end' <<<"$LIST" 2>/dev/null)"
IDS=$(jq -r '(if type=="array" then . else .sessions end)[] | select((.client.label // .label // "")=="t3annex") | .sessionId' <<<"$LIST" 2>/dev/null)
for id in $IDS; do t3 auth session revoke "$id" >/dev/null 2>&1; done
check 0.11 "found our labelled sessions to revoke" test -n "$IDS"
check 0.11 "revoked token -> 401" test "$(code "$T1" GET /api/projects)" = 401
check 0.11 "second revoked token -> 401" test "$(code "$T2" GET /api/projects)" = 401

echo "== busy port (0.3)"
stop
python3 -m http.server $PORT --bind 127.0.0.1 >/dev/null 2>&1 & BLOCK=$!
sleep 1
timeout 20 t3 serve --port $PORT >/tmp/busy.log 2>&1 & T3PID=$!
sleep 12
other=$(ss -ltnpH 2>/dev/null | grep -v ":$PORT " | grep -E 'node|t3|bun' | awk '{print $4}' | tr '\n' ' ')
if kill -0 $T3PID 2>/dev/null; then
  bad 0.3 "with $PORT taken, t3 kept running (listening on: ${other:-unknown}); the companion must detect the real port"
else
  ok 0.3 "with $PORT taken, t3 exited instead of moving to another port"
fi
info 0.3 "t3 said: $(head -c 300 /tmp/busy.log | tr '\n' ' ')"
kill $T3PID $BLOCK 2>/dev/null; wait 2>/dev/null; stop

echo "== hostile planting (0.13)"
rm -rf "$D"; mkdir -p /tmp/evil; ln -s /tmp/evil "$D"
sh "$ISSUE" >/dev/null 2>&1; rc=$?
check 0.13 "symlinked .annex-t3 dir -> script refuses (exit 64)" test $rc -eq 64
check 0.13 "nothing written through the dir symlink" test ! -e /tmp/evil/session
rm -f "$D"; echo decoy >"$D"
sh "$ISSUE" >/dev/null 2>&1; rc=$?
check 0.13 ".annex-t3 is a file -> script refuses (exit 64)" test $rc -eq 64
rm -f "$D"; mkdir -m 700 "$D"; echo untouched >/tmp/evil-target; ln -s /tmp/evil-target "$D/session"
sh "$ISSUE" >/dev/null 2>&1; rc=$?
check 0.13 "planted session symlink: target file is not overwritten" test "$(cat /tmp/evil-target)" = untouched
info 0.13 "planted session symlink: script exit $rc, session now a regular file: $([ -f "$D/session" ] && [ ! -L "$D/session" ] && echo yes || echo no)"
rm -f "$D/session"

echo "== where T3 keeps its secrets (0.14)"
if [ -d "$HOME/.t3" ]; then
  info 0.14 "state dir ~/.t3 (Annex checkpoints include it: not under .annex*)"
  find "$HOME/.t3" -maxdepth 3 \( -path '*secret*' -o -name '*.db' -o -name '*.sqlite*' -o -name '*.bin' -o -name '*key*' \) -printf 'INFO 0.14 %m %s %P\n' 2>/dev/null | head -20
  k=$(find "$HOME/.t3" -name 'server-signing-key.bin' | head -1)
  if [ -n "$k" ]; then check 0.14 "signing key is mode 600" test "$(stat -c %a "$k")" = 600; else info 0.14 "no server-signing-key.bin found"; fi
  hits=0; for t in "$T1" "$T2"; do [ -n "$t" ] && hits=$((hits + $(grep -rlF -- "$t" "$HOME/.t3" 2>/dev/null | wc -l))); done
  check 0.14 "issued tokens are not stored in plaintext under ~/.t3" test $hits -eq 0
else
  info 0.14 "no ~/.t3 directory; state dir is elsewhere"
fi

echo "== candidate fix for checkpoint leakage: T3 state under .annex-t3 (0.15)"
export T3CODE_HOME="$D/t3home"
mkdir -p -m 700 "$D"
issue T3
check 0.15 "issue works with T3CODE_HOME under .annex-t3" test -n "$T3"
start; wait_listen
r=$(ready "$T3"); info 0.15 "relocated: $r"
check 0.15 "server with relocated state accepts that token" test "${r%% *}" = 200
check 0.15 "relocated state holds the signing key" test -n "$(find "$T3CODE_HOME" -name 'server-signing-key.bin' 2>/dev/null)"
stop; unset T3CODE_HOME

echo "== summary: $pass passed, $fail failed"
[ $fail -eq 0 ]
