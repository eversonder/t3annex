# Architecture and security decisions

## Product boundary

T3 Code connects to the companion's future loopback proxy. The companion calls
Annex, which routes to supported providers or the user's own servers. Do not add
provider API clients or provider credentials to this repository. The code is MIT
licensed and forkable; there is no separate built-in Annex-free mode.

Native behavior belongs in Rust so a later desktop shell and headless runner can
share it. This first commit establishes the client/storage boundary without
shipping the reference projects' provider-specific lifecycle code or release machinery.

## Implemented credential handoff

`bootstrap::receive` downloads an already-generated T3 session token through
Annex's file API, persists it in the OS vault, and only then deletes the handoff
file. `SavedCleanupPending` means storage succeeded but deletion needs retry.
After a process crash, repeat the handoff using the same token file; do not mint
a new token for a cleanup retry. The token file must contain the token alone,
without a trailing newline, and is bounded to 4096 bytes.

Provisioning is NOT implemented. Before wiring this handoff into a launcher:

- Create the handoff file atomically with owner-only access, reject symlinks, and
  keep it outside supported checkpoint roots using an explicit tested exclusion.
- Generate the token with T3's supported session command and redirect it directly
  to that file. Never send the token through command output or the task journal.
- Do not assume an arbitrary supplied token works with T3.
- Define expiry and cleanup for abandoned setup. Handle cleanup retries without
  reporting setup failure after the desktop already saved its credential.
- Inspect T3's persisted session state as well as the temporary file. Annex
  exclusions do not govern provider-native disk or memory snapshots.
- Treat owner-readable files as readable by agent code running under that owner.
  Neither secret injection nor file permissions isolate same-user processes.

`RemoteTokenFile` is a low-level operation, not an attestation of those properties.
The generic Annex API does not give this client atomic secure-read-and-delete or
remote permission verification. Production launch stays blocked on provisioning
and recovery tests.

## Next milestones

1. **Annex device authorization:** browser approval, per-device revocation,
   narrowly scoped short-lived access tokens and protected refresh credentials.
   Scope grants to explicit workspaces/resources and approved secret groups;
   define shared-environment access rather than assume per-person ownership.
   Serialize refresh and account for interrupted responses when detecting reuse.
2. **Annex tunnel:** sandbox-initiated TLS connection, one-use enrollment,
   per-incarnation connector credential, explicit local destinations, stream and
   bandwidth limits. Check client authorization on attachment and terminate live
   streams when it is revoked. Revoking one viewer does not revoke other viewers
   or the connector; ending the sandbox does.
3. **T3 provisioning and pairing:** pin a compatible T3 runtime, use its existing
   pairing protocol, authenticate all local access, validate Host and actual T3
   origins, and prevent direct endpoints from bypassing Annex. Remote output
   cannot authorize local commands or file writes. Account for approvals and
   active work when deciding whether an environment can pause.
4. **Desktop shell:** native credential-store integration, device login, environment
   list/create/connect, reconnect and cleanup status. No telemetry by default.
5. **Fleet runner:** jobs claimed through Annex task tokens, isolated workspaces,
   duplicate-safe completion, results and explicit concurrency/spending limits.
   A task token can access other workers' shared state within its task; don't
   describe it as exclusive to one sandbox.

These server features do not exist in the Annex checkout reviewed at commit
`3c351d4`. Implement them in Annex and test the public contract before adding
fictional endpoints to this client. Do not copy published claims about a terminal
tunnel without verifying the implementation in the target revision.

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
