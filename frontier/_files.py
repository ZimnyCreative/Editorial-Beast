"""Workspace I/O primitives that avoid following symlinks or opening special files."""

import json
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import fcntl


def resolve_trusted_root(path: Path) -> Path:
    """Resolve symlinks in an operator-supplied base root without following interior non-existent tails."""
    candidate = Path(path).absolute()
    if ".." in candidate.parts:
        raise ValueError("Parent traversal in directory path")
    tail: list[str] = []
    cur = candidate
    while not cur.exists() and cur != cur.parent:
        tail.append(cur.name)
        cur = cur.parent
    resolved = cur.resolve()
    for part in reversed(tail):
        resolved = resolved / part
    return resolved


def assert_non_symlink_dir(path: Path) -> Path:
    """Confine a directory path, rejecting parent traversal or a symlinked leaf/parent chain."""
    raw = Path(path).absolute()
    if ".." in raw.parts:
        raise ValueError("Parent traversal in directory path")
    if raw.is_symlink():
        raise ValueError("Directory path must not be a symlink")
    # Walk up to nearest existing ancestor and verify no symlinked leaf or interior component.
    existing = raw
    tail: list[str] = []
    while not existing.exists() and not existing.is_symlink() and existing != existing.parent:
        tail.append(existing.name)
        existing = existing.parent
    if existing.is_symlink():
        raise ValueError("Directory path must not traverse a symlink")
    if existing != existing.parent:
        with directory_fd(existing.parent) as pfd:
            info = os.lstat(existing.name, dir_fd=pfd)
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("Directory path must be a real directory, not a symlink or file")
    resolved = resolve_trusted_root(existing)
    for part in reversed(tail):
        resolved = resolved / part
    return resolved


def _normalize_system_temp_prefix(path: Path) -> Path:
    """Rewrite a symlinked system temp prefix (e.g. macOS /var -> /private/var) to its canonical path."""
    raw_tmp = Path(tempfile.gettempdir()).absolute()
    resolved_tmp = raw_tmp.resolve()
    if raw_tmp != resolved_tmp:
        try:
            rel = path.relative_to(raw_tmp)
            return resolved_tmp / rel
        except ValueError:
            pass
    return path


def assert_path_within(path: Path, allowed_root: Path) -> Path:
    raw_root = Path(allowed_root).absolute()
    root = raw_root.resolve()
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate
    else:
        if ".." in candidate.parts:
            raise ValueError("Parent traversal in workspace path")
        if raw_root != root:
            try:
                candidate = root / candidate.relative_to(raw_root)
            except ValueError:
                pass
    if ".." in candidate.parts:
        raise ValueError("Parent traversal in workspace path")
    try:
        candidate.relative_to(root)
        candidate.resolve().relative_to(root)
    except (RuntimeError, ValueError):
        raise ValueError("Path is outside its workspace root") from None
    return candidate


def safe_component(value: str) -> str:
    if not value or value in {".", ".."} or any(c in value for c in "/\\\0"):
        raise ValueError("Expected a single safe path component")
    return value


@contextmanager
def directory_fd(path: Path, *, create: bool = False, base: Path | None = None):
    raw_path = Path(path).absolute()
    if ".." in raw_path.parts:
        raise ValueError("Parent traversal in directory path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if base is not None:
        raw_base = Path(base).absolute()
        if ".." in raw_base.parts:
            raise ValueError("Parent traversal in base directory path")
        resolved_base = raw_base.resolve(strict=True)
        try:
            rel = raw_path.relative_to(raw_base)
        except ValueError:
            rel = raw_path.relative_to(resolved_base)
        parts = rel.parts
        fd = os.open(str(resolved_base), os.O_RDONLY | os.O_DIRECTORY)
    else:
        canonical = _normalize_system_temp_prefix(raw_path)
        parts = canonical.parts[1:]
        fd = os.open(canonical.anchor, flags)
    try:
        for part in parts:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def open_regular_at(parent: int, name: str, flags: int, mode: int = 0o600) -> int:
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError("Expected a regular file with a single hard link")
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def read_file(path: Path):
    with directory_fd(path.parent) as parent:
        fd = open_regular_at(parent, path.name, os.O_RDONLY)
        with os.fdopen(fd, "rb") as file:
            yield file


@contextmanager
def file_lock(path: Path, *, blocking: bool = True):
    with directory_fd(path.parent, create=True) as parent:
        fd = open_regular_at(parent, path.name, os.O_CREAT | os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            yield
        finally:
            os.close(fd)


def atomic_write(path: Path, data: bytes, *, exclusive: bool = False) -> None:
    with directory_fd(path.parent, create=True) as parent:
        tmp = f".frontier-{uuid4().hex}.tmp"
        fd = open_regular_at(parent, tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            if exclusive:
                os.link(tmp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            else:
                os.replace(tmp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
        finally:
            try:
                os.unlink(tmp, dir_fd=parent)
            except FileNotFoundError:
                pass


def append_bytes(path: Path, data: bytes) -> None:
    with directory_fd(path.parent, create=True) as parent:
        fd = open_regular_at(parent, path.name, os.O_CREAT | os.O_APPEND | os.O_WRONLY)
        with os.fdopen(fd, "ab") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.fsync(parent)


def canonical_json(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def strict_json(data: bytes | str):
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON member")
            result[key] = value
        return result

    def reject_constant(_):
        raise ValueError("Non-finite JSON number")

    def parse_float(text):
        value = float(text)
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("Non-finite JSON number")
        return value

    if isinstance(data, bytes):
        data = data.decode("utf-8")
    return json.loads(data, object_pairs_hook=reject_duplicates,
                      parse_constant=reject_constant, parse_float=parse_float)
