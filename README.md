# t3annex

An open-source companion for running T3 Code environments through Annex, on your
sandbox-provider accounts or your own servers. Annex owns routing, provisioning,
queues, fleet planning, secrets, and recovery. A hosted experience where we manage
the infrastructure is a later product.

## Status

Early implementation: a tested Rust library, **not yet an installable desktop app**.
It does not yet launch or pair T3, implement device sign-in, or establish a tunnel.
No production security guarantees or live-provider compatibility are claimed.

Implemented:

- Workspace-bound Annex client: list, create (explicit idempotency key), stop,
  and bounded token-file download/delete through the existing API.
- HTTPS by default, no redirects, no ambient HTTP proxy, bounded responses and
  sanitized errors. HTTP requires explicit development opt-in and a literal
  loopback address.
- OS credential storage through macOS Keychain, Windows Credential Manager, or
  Linux Secret Service. A locked/unavailable vault fails closed, with no plaintext fallback.
- Generated T3 token handoff: read through the file API, save to the credential
  store, then delete the remote file. Storage failure preserves the remote file;
  cleanup failure is returned explicitly for retry.
- Credential entries separated by Annex origin, workspace and sandbox.
- No telemetry code, collector, or analytics dependencies. Any future desktop
  telemetry must require explicit opt-in and start disabled.

The client accepts a credential supplied by its caller for development and tests.
There is deliberately no shipped workspace-key desktop login. Scoped device
authorization in Annex is a prerequisite for public desktop distribution.

## Development

Install Rust through rustup (the repository pins Rust 1.88), then:

```sh
cargo test --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

On Linux, the native keyring dependency needs `pkg-config` and `libdbus-1-dev`
to compile; a Secret Service must be available to use the real credential store.
Tests use local mock HTTP servers and an in-memory storage fixture; they neither
touch the OS vault nor spend provider credits.

For an optional read-only live smoke check, set `T3ANNEX_ORIGIN` (an HTTPS Annex
origin), `T3ANNEX_WORKSPACE`, and `T3ANNEX_DEV_API_KEY` in your local environment,
then run `cargo run --locked --example list`. It lists the first page, persists
no credentials, and never starts compute. The workspace API key is development-only;
do not distribute this example as a desktop login mechanism or put keys in shell history.

See [the architecture and next milestones](docs/architecture.md).

## References

Inspired by [t3boat](https://github.com/paukraft/t3boat) by Pau Kraft and
[t3agent37](https://github.com/07rjain/t3agent37). Their local proxy, pairing and
remote-runtime patterns inform this project. This initial implementation is new
code; upstream code reused later must retain its license and attribution.

Independent project; not affiliated with or endorsed by T3 Code.
