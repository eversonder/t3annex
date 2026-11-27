# t3annex

An open-source companion for running T3 Code environments through Annex, on your
sandbox-provider accounts or your own servers. Annex owns routing, provisioning,
queues, fleet planning, secrets, and recovery. A hosted experience where we manage
the infrastructure is a later product.

## Status

Early implementation: a tested Rust library, **not yet an installable desktop app**.
It does not yet tunnel to T3 or pair T3 desktop. No production security
guarantees or live-provider compatibility are claimed.

Implemented:

- Annex device sign-in through the browser. The refresh token and grant stay in
  the OS credential store (macOS Keychain, Windows Credential Manager, Linux Secret
  Service); access tokens stay in memory. Refreshes are single-flight across
  threads and processes, as Annex revokes a device that presents a replaced token.
  A locked or unavailable vault fails closed, with no plaintext fallback.
- Workspace-bound async Annex client: key info, list (by status), get, create from
  a template with an explicit idempotency key, pause, resume, stop, commands, and
  bounded secret-file read and delete. A 401 refreshes and retries once; a 429 waits
  `Retry-After` (capped) a bounded number of times; errors keep Annex's code.
- HTTPS by default, no redirects, no ambient HTTP proxy, bounded responses and
  sanitized errors. HTTP requires explicit development opt-in and a literal
  loopback address.
- T3 session hand-off: the sandbox mints a session into a never-checkpointed
  `.annex-t3` file, the desktop saves it to the credential store and then deletes
  the file. **Unverified against a running T3**; see
  [the verification plan](docs/t3-session-verification.md).
- No telemetry code, collector, or analytics dependencies. Any future desktop
  telemetry must require explicit opt-in and start disabled.

## Development

Install Rust through rustup (the repository pins Rust 1.89), then:

```sh
cargo test --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

On Linux, the native keyring dependency needs `pkg-config` and `libdbus-1-dev`
to compile; a Secret Service must be available to use the real credential store.
Tests use local mock HTTP servers and an in-memory storage fixture; they neither
touch the OS vault nor spend provider credits.

For an optional live smoke check, run `cargo run --locked --example sign_in`
(set `T3ANNEX_ORIGIN` to use an Annex other than `https://annex.eversonder.com`).
It signs this machine in through the browser, stores the device sign-in in your OS
credential store, and lists running sandboxes. It never starts compute. Revoke the
device in the Annex dashboard when done.

See [the architecture and next milestones](docs/architecture.md).

## References

Inspired by [t3boat](https://github.com/paukraft/t3boat) by Pau Kraft and
[t3agent37](https://github.com/07rjain/t3agent37). Their local proxy, pairing and
remote-runtime patterns inform this project. This initial implementation is new
code; upstream code reused later must retain its license and attribution.

Independent project; not affiliated with or endorsed by T3 Code.
