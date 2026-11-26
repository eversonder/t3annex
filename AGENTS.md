# Working on t3annex

- Keep provider access and orchestration in Annex. This repository is the T3 companion.
- Read docs/architecture.md before changing authentication or lifecycle behavior.
- Do not ship workspace API keys as desktop login. Device auth requires Annex support.
- Never log tokens, auth headers, file contents, prompts or raw upstream errors.
- Never add a plaintext credential-store fallback.
- Telemetry is absent today; future telemetry must be optional and off by default.
- Do not claim pause saves money unless Annex reports that behavior for the provider.
- Preserve attribution when importing upstream code. No upstream code is vendored yet.
- Run cargo test --locked, cargo fmt --check and cargo clippy --locked --all-targets -- -D warnings.
