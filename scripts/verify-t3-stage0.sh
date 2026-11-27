#!/bin/sh
# Stage 0 of docs/t3-session-verification.md: checks T3's session behaviour in a local Linux
# container. No Annex, no provider, no cost. Needs Docker. Usage: scripts/verify-t3-stage0.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^pub const T3_VERSION: &str = "\(.*\)";/\1/p' "$root/src/t3.rs")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Test the exact scripts the companion ships, not copies of them.
extract() {
  awk -v name="$1" '$0 ~ "^pub const " name ": &str = r#\"" {on=1; sub(/^.*r#"/, "")} on{ if (sub(/"#;$/, "")) {print; exit} print }' \
    "$root/src/t3.rs" >"$work/$2"
  [ -s "$work/$2" ] || { echo "could not extract $1 from src/t3.rs" >&2; exit 1; }
}
extract ISSUE_SESSION issue_session.sh
extract START_SERVER start_server.sh
cp "$root/scripts/stage0/checks.sh" "$work/checks.sh"

image="t3annex-stage0:$version"
docker build -q --build-arg "T3CODE_VERSION=$version" -t "$image" "$root/scripts/stage0" >/dev/null
docker run --rm -v "$work:/stage0:ro" "$image" bash /stage0/checks.sh
