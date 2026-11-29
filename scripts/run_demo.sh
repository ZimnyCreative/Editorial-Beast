#!/usr/bin/env bash
# Editorial Beast — Unattended Stop-Press Demo Pack ($0.00, zero API keys, zero network egress)
# Proves all 7 pillars with muted-safe headers:
#   1. Zero-secret doctor  2. Evolving Autonomy Knockout (reversed vs refined) + Flagship #4 galley
#   3. Flagship #1 replay + freshness & SHA-256 audit  4. Zero-CDN Broadsheet  5. Socratic Q&A
#   6. Live Kill Switch (measured ms, exit 130) + KILLED_RECEIPT  7. Judge Gauntlet & 0/120 scorecard

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

DEMO_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/editorial-beast-demo.XXXXXX")"
DEMO_ROOT="$(cd "$DEMO_ROOT" && pwd -P)"
KEEP_DEMO="${KEEP_DEMO:-0}"
cleanup_demo() {
  if [ "$KEEP_DEMO" = "1" ] || [ "$KEEP_DEMO" = "true" ]; then
    printf '\n[KEEP_DEMO=%s] Preserved demo workspace: %s\n' "$KEEP_DEMO" "$DEMO_ROOT"
    printf '  Broadsheet: %s/site/index.html\n' "$DEMO_ROOT"
  else
    rm -rf "$DEMO_ROOT"
  fi
}
trap cleanup_demo EXIT

STATE_DIR="$DEMO_ROOT/state"
OUTPUT_DIR="$DEMO_ROOT/output"
TRACES_DIR="$DEMO_ROOT/traces"
SITE_DIR="$DEMO_ROOT/site"

banner() {
  printf '\n========================================================================\n'
  printf '  %s\n' "$1"
  printf '========================================================================\n'
}

banner "1/7 · Local Runtime & Zero-Secret Doctor (\$0.00, Pure Python 3.12 Stdlib)"
python3 -m frontier doctor

banner "2/7 · Evolving Autonomy Knockout (Day-1 -> Day-2 reversed vs refined) + Flagship #4"
python3 -I scripts/verify_evolving.py --replay
printf '\n--- Flagship #4 Pure Print Galley (critic voice · 50/50 · synthetic case) ---\n'
head -n 5 examples/showcase/04_library_fine_amnesty_critic.md
printf '\n--- Trap Pack Live-Computed Progression Scorecard (cryptographically verified from disk) ---\n'
python3 -m frontier.gauntlet --trap-scorecard

banner "3/7 · Flagship #1 Replay (\$0.00) + Freshness & SHA-256 Audit Verification"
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

banner "4/7 · Offline Static Broadsheet (Zero CDN, Zero JS, Reader-Triage + Socratic Cards)"
python3 -m frontier publish --output-dir "$OUTPUT_DIR" --site-dir "$SITE_DIR"
printf 'Broadsheet index: %s/index.html (zero CDN, zero JS, zero tracking)\n' "$SITE_DIR"

banner "5/7 · Evidence-Locked Socratic Seminar (1-Turn Grounded Q&A)"
printf 'Which observable measurement would falsify the thesis?\nquit\n' | \
  python3 -m frontier socratic \
    --packet "$OUTPUT_DIR/demo-flagship" \
    --state-dir "$STATE_DIR" \
    --audit-out "$DEMO_ROOT/socratic_session.jsonl" \
    --max-turns 2

banner "6/7 · Stop-Press Kill Switch (Live Mid-Flight HTTP Socket Abort, Exit 130) & KILLED_RECEIPT Seal"
KILL_ATTEMPT=1
KILL_RC=1
while [ "$KILL_ATTEMPT" -le 3 ]; do
  KILL_STATE="$DEMO_ROOT/kill_state_${KILL_ATTEMPT}"
  KILL_OUT="$DEMO_ROOT/kill_out_${KILL_ATTEMPT}"
  KILL_TRACES="$DEMO_ROOT/kill_traces_${KILL_ATTEMPT}"
  set +e
  python3 -I scripts/run_m14_demo.py --prove-inflight-kill \
    --state-dir "$KILL_STATE" \
    --output-dir "$KILL_OUT" \
    --traces-dir "$KILL_TRACES" \
    --run-id demo-kill
  KILL_RC=$?
  set -e
  if [ "$KILL_RC" -eq 0 ] || [ "$KILL_RC" -ne 75 ]; then
    break
  fi
  KILL_ATTEMPT=$((KILL_ATTEMPT + 1))
done
if [ "$KILL_RC" -ne 0 ]; then
  exit "$KILL_RC"
fi
python3 -m frontier verify-packet "$KILL_OUT/demo-kill" --audit-trace "$KILL_TRACES/demo-kill.jsonl"
(cd "$DEMO_ROOT" && PYTHONPATH="$REPO_ROOT" python3 -m frontier resume --clear --state-dir "$KILL_STATE")

banner "7/7 · Full Offline Judge Gauntlet (<15s, \$0.00)"
python3 -m frontier gauntlet

banner "DEMO COMPLETE · ALL 7 PILLARS VERIFIED AT \$0.00"
