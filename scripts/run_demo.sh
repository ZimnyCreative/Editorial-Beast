#!/usr/bin/env bash
# Editorial Beast — Unattended Stop-Press Demo Pack ($0.00, zero API keys, zero network egress)
# Proves all 7 pillars with muted-safe headers:
#   1. Zero-secret doctor  2. Evolving Autonomy Knockout (reversed vs refined) + Flagship #4 galley
#   3. Flagship #1 replay + freshness & SHA-256 audit  4. Zero-CDN Broadsheet  5. Socratic Q&A
#   6. Live Kill Switch (measured ms, exit 130) + KILLED_RECEIPT  7. Judge Gauntlet & 0/120 scorecard

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Choose where the disposable workspace goes BEFORE creating it. persist_site refuses a source tree below a
# symlinked or replaceable ancestor, so such a TMPDIR must be passed over here, not discovered at stage 4.
# The path helpers are identical to the ones in persist_site; a test keeps the two copies from drifting.
# BEGIN select_demo_tmp_base
select_demo_tmp_base() {
  python3 -I - <<'SELECT_DEMO_TMP_BASE_PY'
import os
import stat
import sys

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _absolute_parts(path_str):
    if not path_str or "\0" in path_str:
        raise ValueError("empty path or NUL byte")
    if not path_str.startswith("/"):
        path_str = os.getcwd() + "/" + path_str
    parts = [part for part in path_str.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise ValueError("parent traversal")
    return parts


def _printable_path(parts):
    path = "/" + "/".join(parts)
    # The shell captures one line, so a path holding a line break could not be reported exactly.
    if "\n" in path or "\r" in path:
        raise ValueError("line break in path")
    return path


def _assert_trusted_dir(fd):
    st = os.fstat(fd)
    uid = os.geteuid()
    if st.st_uid not in (0, uid):
        raise PermissionError("ancestor directory is not owned by root or this user")
    if (st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX):
        raise PermissionError("ancestor directory allows other users to replace entries")


def _open_dir_nofollow(path_str):
    # Every directory from / down is checked: a replaceable ancestor could redirect the whole path below it.
    parts = _absolute_parts(path_str)
    fd = os.open("/", DIR_FLAGS)
    try:
        _assert_trusted_dir(fd)
        for part in parts:
            next_fd = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            _assert_trusted_dir(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


def main():
    # The last entry is the physical system temp directory, because on macOS /tmp is itself a symlink.
    for base in (os.environ.get("TMPDIR", ""), "/tmp", os.path.realpath("/tmp")):
        try:
            path = _printable_path(_absolute_parts(base))
            os.close(_open_dir_nofollow(base))
        except (OSError, ValueError):
            continue
        if os.access(base, os.W_OK | os.X_OK):
            sys.stdout.buffer.write(os.fsencode(path) + b"\n")
            return
    raise SystemExit("[demo] No safe temp directory is available for the demo workspace.")


main()
SELECT_DEMO_TMP_BASE_PY
}
# END select_demo_tmp_base

DEMO_TMP_BASE="$(select_demo_tmp_base)"
DEMO_ROOT="$(umask 077 && mktemp -d "${DEMO_TMP_BASE}/editorial-beast-demo.XXXXXX")"
DEMO_ROOT="$(cd "$DEMO_ROOT" && pwd -P)"
KEEP_DEMO="${KEEP_DEMO:-0}"
BROADSHEET_DIR=""
cleanup_demo() {
  if [ "$KEEP_DEMO" = "1" ] || [ "$KEEP_DEMO" = "true" ]; then
    printf '\n[KEEP_DEMO=%s] Preserved demo workspace: %s\n' "$KEEP_DEMO" "$DEMO_ROOT"
    printf '  Broadsheet: %s/site/index.html\n' "$DEMO_ROOT"
  else
    rm -rf "$DEMO_ROOT"
  fi
}
trap cleanup_demo EXIT

# Copy the broadsheet out of the disposable workspace so the printed URL stays live after cleanup.
# The copy always goes into a directory this run creates: nothing that already exists is reused or deleted,
# and a destination with a symlink anywhere in its path is refused. Every path walk, mkdir, and file copy
# goes through O_NOFOLLOW directory descriptors, so no pathname is checked first and then resolved again.
# BEGIN persist_site
persist_site_helper() {
  # The quoted heredoc is never interpolated; paths reach the helper only through the environment.
  SITE_DIR="$SITE_DIR" DEMO_SITE_OUT="${DEMO_SITE_OUT:-}" TMPDIR="${TMPDIR:-/tmp}" python3 -I - <<'PERSIST_SITE_PY'
import os
import secrets
import shutil
import stat
import sys

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _absolute_parts(path_str):
    if not path_str or "\0" in path_str:
        raise ValueError("empty path or NUL byte")
    if not path_str.startswith("/"):
        path_str = os.getcwd() + "/" + path_str
    parts = [part for part in path_str.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise ValueError("parent traversal")
    return parts


def _printable_path(parts):
    path = "/" + "/".join(parts)
    # The shell captures one line, so a path holding a line break could not be reported exactly.
    if "\n" in path or "\r" in path:
        raise ValueError("line break in path")
    return path


def _assert_trusted_dir(fd):
    st = os.fstat(fd)
    uid = os.geteuid()
    if st.st_uid not in (0, uid):
        raise PermissionError("ancestor directory is not owned by root or this user")
    if (st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX):
        raise PermissionError("ancestor directory allows other users to replace entries")


def _open_dir_nofollow(path_str):
    # Every directory from / down is checked: a replaceable ancestor could redirect the whole path below it.
    parts = _absolute_parts(path_str)
    fd = os.open("/", DIR_FLAGS)
    try:
        _assert_trusted_dir(fd)
        for part in parts:
            next_fd = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            _assert_trusted_dir(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _make_private_dir(parent_fd, name):
    # mkdir and open are separate calls, so the parent must stop other users replacing the entry between them:
    # either only this user can write to it, or it is sticky and owned by root or this user.
    pst = os.fstat(parent_fd)
    uid = os.geteuid()
    parent_private = pst.st_uid == uid and (pst.st_mode & 0o022) == 0
    parent_sticky = bool(pst.st_mode & stat.S_ISVTX) and pst.st_uid in (0, uid)
    if not (parent_private or parent_sticky):
        raise PermissionError("parent directory allows other users to replace entries")
    old_umask = os.umask(0o077)
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    finally:
        os.umask(old_umask)
    fd = os.open(name, DIR_FLAGS, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        if st.st_uid != uid or (stat.S_IMODE(st.st_mode) & 0o077) != 0 or os.listdir(fd) != []:
            raise PermissionError("new directory is not private, empty, and owned by this user")
        os.chmod(fd, 0o700)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _create_requested(requested):
    head, sep, leaf = requested.rstrip("/").rpartition("/")
    if leaf in ("", ".", ".."):
        raise ValueError("destination needs a new directory name")
    parent = (head or "/") if sep else "."
    path = _printable_path([*_absolute_parts(parent), leaf])
    parent_fd = _open_dir_nofollow(parent)
    try:
        # mkdir fails atomically if anything, including a dangling symlink, is already there.
        return _make_private_dir(parent_fd, leaf), path
    finally:
        os.close(parent_fd)


def _create_fresh(tmpdir):
    # The last entry is the physical system temp directory, because on macOS /tmp is itself a symlink.
    for base in (tmpdir, "/tmp", os.path.realpath("/tmp")):
        try:
            parts = _absolute_parts(base)
            _printable_path(parts)
            base_fd = _open_dir_nofollow(base)
        except (OSError, ValueError):
            continue
        try:
            name = "eb-demo-site." + secrets.token_hex(6)
            return _make_private_dir(base_fd, name), _printable_path([*parts, name])
        except (OSError, ValueError):
            continue
        finally:
            os.close(base_fd)
    raise SystemExit("[demo] No safe temp directory is available for the broadsheet.")


def _copy_tree(src_fd, dst_fd):
    for name in sorted(os.listdir(src_fd)):
        mode = os.stat(name, dir_fd=src_fd, follow_symlinks=False).st_mode
        if stat.S_ISDIR(mode):
            child_src = os.open(name, DIR_FLAGS, dir_fd=src_fd)
            try:
                child_dst = _make_private_dir(dst_fd, name)
                try:
                    _copy_tree(child_src, child_dst)
                finally:
                    os.close(child_dst)
            finally:
                os.close(child_src)
        elif stat.S_ISREG(mode):
            in_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=src_fd)
            with os.fdopen(in_fd, "rb") as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    raise SystemExit("[demo] The broadsheet holds a non-regular file.")
                out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                out_fd = os.open(name, out_flags, 0o600, dir_fd=dst_fd)
                with os.fdopen(out_fd, "wb") as target:
                    shutil.copyfileobj(source, target)
        else:
            raise SystemExit("[demo] The broadsheet holds a symlink or special file.")


def main():
    os.umask(0o077)
    src_fd = _open_dir_nofollow(os.environ["SITE_DIR"])
    created = None
    requested = os.environ.get("DEMO_SITE_OUT", "")
    if requested:
        try:
            created = _create_requested(requested)
        except (OSError, ValueError):
            print(
                "[demo] Requested broadsheet directory is not safe to use; using a fresh directory.",
                file=sys.stderr,
            )
    dst_fd, path = created or _create_fresh(os.environ.get("TMPDIR", ""))
    try:
        _copy_tree(src_fd, dst_fd)
    finally:
        os.close(dst_fd)
        os.close(src_fd)
    sys.stdout.buffer.write(os.fsencode(path) + b"\n")


main()
PERSIST_SITE_PY
}

persist_site() {
  BROADSHEET_DIR="$(persist_site_helper)"
}
# END persist_site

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
# persist_site refuses group- or world-writable source directories, so a permissive caller umask must not apply.
(umask 077; python3 -m frontier publish --output-dir "$OUTPUT_DIR" --site-dir "$SITE_DIR")
if [ "$KEEP_DEMO" = "1" ] || [ "$KEEP_DEMO" = "true" ]; then
  BROADSHEET_DIR="$SITE_DIR"
else
  persist_site
fi
printf 'Broadsheet index: file://%s/index.html (zero CDN, zero JS, zero tracking)\n' "$BROADSHEET_DIR"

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

banner "7/7 · Self-Indicting README.claims.lock + Full Offline Judge Gauntlet (<15s, \$0.00)"
python3 -I scripts/build_self_receipts.py --check
python3 -m frontier gauntlet

banner "DEMO COMPLETE · ALL 7 PILLARS VERIFIED AT \$0.00"
printf 'Demo broadsheet:  file://%s/index.html\n' "$BROADSHEET_DIR"
printf 'Newsroom Portal:  file://%s/examples/showcase/index.html\n' "$REPO_ROOT"
