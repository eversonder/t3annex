# Architecture and security decisions

## Product boundary

T3 Code connects to the companion's future loopback proxy. The companion calls
Annex, which routes to supported providers or the user's own servers. Do not add
provider API clients or provider credentials to this repository. The code is MIT
licensed and forkable; there is no separate built-in Annex-free mode.

Native behavior belongs in Rust so a later desktop shell and headless runner can
share it. This first commit establishes the client/storage boundary without
shipping the reference projects' provider-specific lifecycle code or release machinery.

## Annex contract

Annex `main` now provides what this companion needs: device sign-in
(`/v1/auth/cli/start` + `/token` with `kind: device`, `/v1/auth/device/refresh`,
`GET /v1/key`), sandbox lifecycle (create from a template, pause, resume, stop),
commands, the file API, and a tunnel (`wss …/sandboxes/{id}/tunnel?port=N`)
dialled out from inside the sandbox. The Annex companion guide (26 Nov 2026) is
the working reference; verify each endpoint against Annex source before relying
on it. Do not add calls for things the guide marks "not in Annex".

## Implemented

- `auth::Device`: browser sign-in; the refresh token and grant (workspace, secret
  groups) live only in the OS vault, access tokens only in memory. Refreshes are
  single-flight: a mutex in-process and an OS file lock across processes, with the
  vault re-read inside the lock, because Annex revokes a device when a replaced
  refresh token is presented. If the vault fails after a rotation, the new token is
  kept in memory and used next.
- `annex::Annex`: every call takes a token from a `TokenSource`; a 401 drops it and
  retries once (a second 401 is `SignInAgain`); a 429 waits `Retry-After` (capped)
  a bounded number of times. Errors keep Annex's `code` and 422 field messages;
  `Display` never contains upstream text.
- `t3` + `bootstrap`: T3 session hand-off (below).

**Known gap, Annex side:** if a refresh response is lost after Annex rotated the
token, the client holds only the replaced token, and presenting it later revokes
the device. Annex needs a short grace window (accept the previous token once and
return the same successor) to make this safe. Until then, a dropped refresh can
force a new sign-in.

## T3 session hand-off

T3 cannot accept a session token generated elsewhere (no token-file option), so
the companion guide's "desktop writes a `t3s_` token" step does not apply. The
sandbox mints the session with `t3 auth session issue --token-only` into
`$HOME/.annex-t3/session` (never checkpointed by Annex), printing only `$HOME`.
`bootstrap::receive` then reads it once through the file API, saves it in the OS
vault under the origin/workspace/sandbox account, and only then deletes the file.
`SavedCleanupPending` means storage succeeded but deletion needs a retry
(`t3::finish_handoff`); never mint a new session just to retry cleanup. The local
proxy will present this session upstream as `Authorization: Bearer`; T3 desktop
pairs with the proxy, never with the sandbox.

T3's signing key would otherwise travel in checkpoints, so a restored or cloned
sandbox would accept old sessions (verified on Annex). Both scripts therefore keep
`~/.t3/userdata/secrets` as a symlink into `~/.annex-t3`, which Annex never
checkpoints, while T3's projects and threads stay checkpointed. Run
`ISSUE_SESSION`, then `START_SERVER`. Status per check is in
`docs/t3-session-verification.md`; the crate's own end-to-end hand-off (1.1) is
still open.

## Next milestones

1. **Verify T3 sessions** (`docs/t3-session-verification.md`).
2. **Tunnel client:** native WebSocket with the device bearer, a JSON preamble
   (`status`, `ready`, `error`) then raw bytes; one WebSocket per TCP connection,
   few and long-lived; no half-close; backoff 1–30 s; no reconnect after "access
   ended" until re-authorized.
3. **Local proxy and pairing:** owner-only Unix socket / named pipe preferred,
   otherwise `127.0.0.1` on a random port; one-time pairing code (≥8 chars, 2 min,
   single use, 5 attempts); paired secret on every connection; exact Host check,
   no CORS, Origin only T3's own; relay only.
4. **Lifecycle:** sleep/wake, pause/resume (re-run the idempotent T3 start),
   restore/replacement (new sandbox id → new session), stop (forget the session),
   revocation (clear the vault), 12-hour tunnel limit.
5. **Desktop shell:** device login, environment list/create/connect, reconnect
   and cleanup status. No telemetry by default.
6. **Fleet runner:** jobs claimed through Annex task tokens, isolated workspaces,
   duplicate-safe completion, explicit concurrency and spending limits. A task
   token can reach other workers' shared state within its task.
7. **Per-provider end-to-end check** before claiming support for a provider.

A device token is a workspace key in the approver's name: within the workspace it
can manage any sandbox, not only ones this app made. Scoping devices to resources
would need Annex work; until then, do not describe it as narrower.

## Credentials and trust

Provider credentials stay in Annex's vault. Model credentials may be injected via
Annex secret groups, but hostile sandbox code may extract them; a model gateway
could reduce that exposure later. Connector credentials cannot call provisioning,
secrets, queues, or other Annex APIs. Task tokens serve queues/shared state.

TLS to Annex authenticates each leg; it is not end-to-end encryption past Annex.
T3's own session authentication must remain inside the relay. An additional
end-to-end encryption claim requires a separate implementation and verification.

Tunnels ordinarily target only the T3 service. Agent OAuth callbacks, if needed,
require separate time-limited authorization for a specific loopback listener;
never expose general SOCKS/CONNECT or arbitrary destination forwarding.

Launch tests must cover wrong workspace/sandbox, credential replay, viewer
revocation during an active stream, pause/resume, snapshot restore, replacement,
provider disconnection, credential cleanup failures and hostile remote output.
