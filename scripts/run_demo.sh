#!/usr/bin/env bash
# Editorial Beast — Stop-Press Unattended Demo Pack ($0.00, zero API keys, zero network egress)
# Proves: doctor -> Flagship replay + freshness/audit -> reader-triage Broadsheet + Socratic seminar
#         -> Live Kill Switch (<250ms, exit 130) + KILLED_RECEIPT verification -> frontier gauntlet.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

DEMO_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/editorial-beast-demo.XXXXXX")"
trap 'rm -rf "$DEMO_ROOT"' EXIT

STATE_DIR="$DEMO_ROOT/state"
OUTPUT_DIR="$DEMO_ROOT/output"
TRACES_DIR="$DEMO_ROOT/traces"
SITE_DIR="$DEMO_ROOT/site"

banner() {
  printf '\n====================================================================\n'
  printf '  %s\n' "$1"
  printf '====================================================================\n'
}

banner "1/6 · Local Runtime & Zero-Secret Doctor"
python3 -m frontier doctor

banner "2/6 · Flagship Replay (\$0.00) + Freshness & SHA-256 Audit Verification"
python3 -m frontier run \
  --corpus examples/corpus \
  --backend replay \
  --replay-file examples/replays/flagship_editorial_replay.jsonl \
  --as-of 2026-11-28T00:00:00Z \
  --run-id demo-flagship \
  --state-dir "$STATE_DIR" \
  --output-dir "$OUTPUT_DIR" \
  --traces-dir "$TRACES_DIR"

python3 -m frontier verify-packet "$OUTPUT_DIR/demo-flagship" \
  --audit-trace "$TRACES_DIR/demo-flagship.jsonl" \
  --check-freshness --stale-days 30
python3 -m frontier verify-audit "$TRACES_DIR/demo-flagship.jsonl"

printf '\n--- 30-Second Glance Card (editorial_memo.md) ---\n'
sed -n '1,10p' "$OUTPUT_DIR/demo-flagship/editorial_memo.md"

banner "3/6 · Offline Static Broadsheet (Reader-Triage Band + Socratic Cards)"
python3 -m frontier publish --output-dir "$OUTPUT_DIR" --site-dir "$SITE_DIR"
printf 'Broadsheet index: %s/index.html (zero CDN, zero JS, zero tracking)\n' "$SITE_DIR"

banner "4/6 · Evidence-Locked Socratic Seminar (1-Turn Grounded Q&A)"
printf 'Which observable measurement would falsify the thesis?\nquit\n' | \
  python3 -m frontier socratic \
    --packet "$OUTPUT_DIR/demo-flagship" \
    --state-dir "$STATE_DIR" \
    --audit-out "$DEMO_ROOT/socratic_session.jsonl" \
    --max-turns 2

banner "5/6 · Live Emergency Kill Switch (<250ms, Exit 130) & KILLED_RECEIPT Seal"
KILL_STATE="$DEMO_ROOT/kill_state"
KILL_OUT="$DEMO_ROOT/kill_out"
KILL_TRACES="$DEMO_ROOT/kill_traces"
python3 -m frontier kill --state-dir "$KILL_STATE" --reason "Stop-press demo halt"
set +e
python3 -m frontier run \
  --corpus examples/corpus \
  --backend mock \
  --run-id demo-kill \
  --state-dir "$KILL_STATE" \
  --output-dir "$KILL_OUT" \
  --traces-dir "$KILL_TRACES"
KILL_EXIT=$?
set -e
if [ "$KILL_EXIT" -ne 130 ]; then
  printf 'ERROR: expected exit code 130 on tripped kill switch, got %d\n' "$KILL_EXIT" >&2
  exit 1
fi
printf 'Verified fail-closed exit code: %d\n' "$KILL_EXIT"
python3 -m frontier verify-packet "$KILL_OUT/demo-kill" --audit-trace "$KILL_TRACES/demo-kill.jsonl"
python3 -m frontier resume --clear --state-dir "$KILL_STATE"

banner "6/6 · Full Offline Judge Gauntlet (<15s, \$0.00)"
python3 -m frontier gauntlet

banner "DEMO COMPLETE · ALL 6 PILLARS VERIFIED AT \$0.00"
