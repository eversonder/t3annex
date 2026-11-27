# Verifying T3 session authentication (problem 2)

`src/t3.rs` assumes a T3 behaviour that nobody here has run yet. This plan must pass before the
tunnel client and local proxy rely on it. Record results (pass, fail, observed output) in this file.

## What is known, and from where

From reading `pingdotgg/t3code` at tag `v0.1.13` (commit `bc0f04da94f6`), not from running it:

- T3 has **no** `--token-file` and cannot be handed an externally generated session token. The
  Annex companion guide's task 6 (desktop writes a `t3s_` token in) does not match T3.
- Sessions are minted where the server lives: `t3 auth session issue --token-only [--ttl] [--label]`.
  Tokens are `payload.HMAC`, signed with `<state>/secrets/server-signing-key.bin` (0600), checked
  against a SQLite session row, valid 30 days by default and across restarts.
- Clients authenticate with `Authorization: Bearer` (also cookie or DPoP). WebSockets use a
  5-minute `wsTicket` from `POST /api/auth/websocket-ticket`, or fall back to the bearer check.
- `t3 serve` binds `127.0.0.1` by default, port 3773, and **picks another port if 3773 is busy**.
  In a terminal it prints `Token:` and `Pairing URL:` to stdout.
- No Host-header allowlist; Origin is checked only for cookie credentials.
- `--bootstrap-fd` with `--mode desktop` accepts an outside "desktop bootstrap token", but it is a
  plaintext, reusable-for-24h, admin-scoped pairing seed, and desktop mode exits when its parent
  process changes. Rejected for remote use.
- t3boat and t3agent37 both run `t3 auth session issue --token-only --ttl 3650d` remotely and send
  the result upstream as `Authorization: Bearer` from a local proxy. The proxy is the auth server
  that T3 desktop pairs with.

## Design under test

1. The template installs T3 `0.1.13` (pinned in `t3::T3_VERSION`).
2. The companion runs `t3::ISSUE_SESSION` through Annex commands. It mints a session into
   `$HOME/.annex-t3/session` (dir 0700, file 0600, noclobber) and prints only `$HOME`. The token
   never appears in command text or output, both of which Annex stores in Activity.
3. The companion reads the file once through the file API, saves it in the OS vault under the
   sandbox's account, then deletes the file (`bootstrap::receive`).
4. The T3 server runs `t3 serve` on `127.0.0.1:3773`. The companion's proxy adds
   `Authorization: Bearer <session>` to traffic it carries through the Annex tunnel. T3 desktop
   pairs with the proxy, never with the sandbox.

## Stage 0: local container, no Annex, no cost

Automated: `scripts/verify-t3-stage0.sh` (needs Docker; about 1–4 minutes). It extracts
`ISSUE_SESSION` and `START_SERVER` from `src/t3.rs`, so it tests exactly what ships.

Run in `ubuntu:24.04` as a non-root user, installed the way the template will install it:
`curl -fsSL https://t3.codes/install.sh | T3CODE_VERSION=0.1.13 sh`. Save `install.sh` and record
its SHA-256 first: piping an unpinned script into a shell is the main supply-chain risk here.

| # | Check | Pass when | If it fails |
|---|---|---|---|
| 0.1 | Headless install | `t3 --version` reports 0.1.13; nothing asks for input | Install via `npx t3@0.1.13` with a lockfile |
| 0.2 | Loopback only | `ss -ltnp` shows `127.0.0.1:3773`, never `0.0.0.0`/`[::]` | Pass `--host 127.0.0.1` explicitly; never `--lan` |
| 0.3 | Busy port | With 3773 taken, the server fails or the companion detects the real port | Start script checks the bound port and fails loudly |
| 0.4 | Nothing secret in server output or on disk | Under `nohup … >log 2>&1 &`, log has no `Token:`, pairing URL or session | Send server output to `/dev/null` or into `.annex-t3/` |
| 0.5 | Issue script works verbatim | `sh -c "$ISSUE_SESSION"` exits 0, stdout is exactly `$HOME` | Fix flags (`--ttl` format, `--label`) in `src/t3.rs` |
| 0.6 | File shape | dir 0700, file 0600, one line, no trailing newline, ≤4096 printable ASCII bytes | Adjust trimming; `Secret` rejects anything else |
| 0.7 | Issue vs server order | Issuing works before the server starts, while it runs, and after a restart | Sequence start/issue in the companion accordingly |
| 0.8 | Bearer works for HTTP | An authenticated route answers with the token, 401 without, 401 with a wrong one | Proxy must use another scheme (cookie/DPoP) |
| 0.9 | WebSocket | Ticket from `/api/auth/websocket-ticket` + `?wsTicket=` upgrades; no ticket and no bearer is refused | Proxy implements the ticket step |
| 0.10 | Survives restart | Token still accepted after `t3 serve` restarts | Re-issue after every restart |
| 0.11 | Revocation | A command revokes one session (`t3 auth session …`); next request is 401 | Without it, sign-out cannot end a T3 session |
| 0.12 | Detaching | Server keeps running after the launching shell exits; start command is idempotent | Use `setsid`, check with `pgrep` |
| 0.13 | Hostile planting | Pre-create `$HOME/.annex-t3` as a symlink, or plant `session` as a file or symlink: the script exits non-zero and writes nothing through it | Fix the script |
| 0.14 | Where secrets live | List the state dir: signing key, SQLite, pairing links; note modes | Feeds 1.4 below |

Fill in the exact authenticated route for 0.8 from `packages/contracts/src/environmentHttp.ts` at
the pinned tag.

### Stage 0 results: 27 Nov 2026, T3 v0.1.13, linux/arm64

37/37 checks pass, three consecutive runs. Installer SHA-256
`4c9ae8b5349d0d83afbe161f6d63b125c79f519ee8ab4ad85d64b9e06d0865d4`.

- **0.1, 0.5–0.7 pass.** The install is headless. The issue script works before, during and after
  the server runs. The token is 671 printable bytes, has no newline, and lands in a 0600 file inside a 0700 dir.
- **0.2, 0.3 pass.** It binds `127.0.0.1` only. With an explicit `--port`, a busy port makes T3 exit; it
  does not move to another port.
- **0.4: fixed.** `t3 serve` prints a live pairing code and pairing URL at start even with no
  terminal. A pairing code can be exchanged for a session. `START_SERVER` now discards server
  output (`/dev/null`). The check confirms no code reaches disk.
- **0.8 passes.** `Authorization: Bearer` gives 200 on `GET /api/projects`; no token or a wrong token gives 401.
- **0.9 passes, with a protocol parameter.** `/ws` needs `?orchestrationProtocol=2` (otherwise 426). Then both
  `&wsTicket=` (from `POST /api/auth/websocket-ticket`) and a bearer header give 101; no credentials give 401.
  The proxy must send the protocol parameter for the version it pins.
- **0.10 passes.** Sessions survive a restart. T3 can accept connections about 1 s before it serves
  requests; poll for readiness.
- **0.11 passes.** `t3 auth session list --json` (label at `.client.label`) and `t3 auth session revoke <id>` →
  401 at once.
- **0.12, 0.16: fixed.** The original `pgrep -f "t3 serve …"` matched the shell running the check, so it
  never started T3. The PDF's task 5 example has the same bug. Also, after SIGTERM T3 stops listening
  before its process exits. `START_SERVER` now checks "does the port answer", kills leftovers,
  and uses `[t]3` patterns.
- **0.13 passes.** A symlinked or file `.annex-t3` makes the script refuse (exit 64). A planted `session` symlink is
  removed, not written through.
- **0.14 passes.** State is in `~/.t3/userdata`: `secrets/` (0700) holds `server-signing-key.bin` and three other
  keys (0600), plus `statev2.sqlite`. Issued tokens are not stored in plaintext. Because `~/.t3` is
  **not** under `.annex*`, 1.4 is expected to fail as things stand.
- **0.15 passes.** With `T3CODE_HOME=$HOME/.annex-t3/t3home`, issue and serve work and the keys live there. That
  is the candidate fix for 1.4. Check what else moves with it (projects, settings) before adopting.

New follow-up: a default `session issue` grants every scope (`access:write`, `settings:write`,
`providers:manage`, `filesystem:write`, …). Find the minimum scopes T3 desktop needs through the proxy and
pass `--scopes` to issue only those.

## Stage 1: one real Annex sandbox (small cost)

Use a template named `t3` whose set-up commands do the stage 0 install. Grant the device one test
secret group.

| # | Check | Pass when |
|---|---|---|
| 1.1 | Hand-off end to end | `t3::issue_session` returns `SavedAndRemoved`; `test -e ~/.annex-t3/session` then fails |
| 1.2 | Activity is clean | The command's text and output in Activity contain no token. T3 tokens lack the `t3s_` prefix, so **Annex will not redact them**; cleanliness must come from the script |
| 1.3 | Through the tunnel | `annex tunnel <id> 3773` locally, then the 0.8 request with the vault token succeeds |
| 1.4 | **Checkpoint/restore** | Restore a checkpoint into a new sandbox; the old token is **rejected** there |
| 1.5 | Pause/resume | After resume, re-running the start command restores service; the token still works (or re-issue is needed) |
| 1.6 | Cleanup retry | Make the delete fail (e.g. `chattr +i`, or a cut connection), get `SavedCleanupPending`, then `finish_handoff` removes it without minting again |

1.4 is the most important check. Annex leaves only `.annex*` paths out of checkpoints and template
layers. If T3's state directory (signing key and session DB) is in a checkpoint, every restored or
cloned sandbox accepts the old token, and anyone holding a checkpoint can mint new ones. Expected
fix if it fails: run T3 with `T3CODE_HOME` (or just its `secrets/` dir) under `$HOME/.annex-t3/`,
then re-check what user data that also drops from checkpoints.

## Stage 2: each supported provider

Repeat 1.1–1.5 on every provider the companion will claim to support (the companion guide's
task 12), recording how long the first and second tunnel opens take.

## Accepted risks (write down, do not "fix")

- The agent runs as T3's user, so it can read T3's signing key and mint sessions. The session only
  reaches that same sandbox's T3, and only through an Annex tunnel that needs this device's sign-in,
  so the reach is the sandbox the agent already controls.
- On some providers, Annex moves file contents through the provider's command channel, so the
  provider can see the token in transit.

## Exit criteria

Stage 0 all pass (or fixed and re-run), plus 1.1–1.4 pass on at least one provider. Then remove the
UNVERIFIED note from `src/t3.rs` and record the verified T3 commit here.
