"""Irrevocable process-wide offline network audit hook (``--offline`` / ``FRONTIER_OFFLINE=1``).

Uses Python's :func:`sys.addaudithook` so that once enabled in a process, no code path
(including third-party/stdlib helpers, ``socket``, ``urllib``, ``http.client``, ``ftplib``,
or ``smtplib``) can remove or bypass the guard to emit outbound network traffic or DNS
queries.

Local ``AF_UNIX`` IPC sockets remain permitted. Loopback IP sockets (``127.0.0.1`` /
``::1`` / ``localhost``) are blocked by default and only permitted when explicitly
enabled via ``allow_loopback=True`` (used by ``frontier proof`` and ``frontier gauntlet``
for their local mid-flight kill-switch loopback harness).
"""

from __future__ import annotations

import ipaddress
import os
import socket
import sys
import threading
import urllib.parse
from typing import Any

from frontier.safety.audit import redact_secrets

_SOCKET_ADDR_EVENTS = frozenset({
    "socket.connect",
    "socket.bind",
    "socket.sendto",
    "socket.sendmsg",
})
_DNS_EVENTS = frozenset({
    "socket.getaddrinfo",
    "socket.gethostbyname",
    "socket.gethostbyaddr",
    "socket.getnameinfo",
})
_UNCONDITIONAL_BLOCK_EVENTS = frozenset({
    "ftplib.connect",
    "smtplib.connect",
})
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})

_STATE_LOCK = threading.Lock()
_HOOK_INSTALLED = False
_ALLOW_LOOPBACK = False
_VERIFY_EVENT = "frontier.offline.verify"
_VERIFY_SENTINEL = object()


class OfflineNetworkBlockedError(RuntimeError):
    """Raised when a blocked network or DNS operation is attempted in ``--offline`` mode."""


def is_offline_env_enabled(env: dict[str, str] | os._Environ[str] | None = None) -> bool:
    """Return ``True`` when ``FRONTIER_OFFLINE`` requests offline audit enforcement."""
    source = os.environ if env is None else env
    raw = str(source.get("FRONTIER_OFFLINE", "")).strip().casefold()
    return raw in _TRUTHY_ENV_VALUES


def is_offline_hook_installed() -> bool:
    """Return whether the irrevocable offline audit hook is active in this process."""
    with _STATE_LOCK:
        return _HOOK_INSTALLED


def offline_hook_policy() -> dict[str, bool]:
    """Return a snapshot of the active offline hook installation state and loopback policy."""
    with _STATE_LOCK:
        return {
            "installed": _HOOK_INSTALLED,
            "allow_loopback": _ALLOW_LOOPBACK,
        }


def _is_loopback_host(host: object) -> bool:
    """Return ``True`` only for explicit loopback IP literals or ``localhost``."""
    if host is None:
        return False
    if isinstance(host, bytes):
        try:
            host = host.decode("ascii")
        except UnicodeDecodeError:
            return False
    if not isinstance(host, str):
        return False
    cleaned = host.strip().strip("[]").lower()
    if not cleaned:
        return False
    if cleaned in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return bool(ipaddress.ip_address(cleaned).is_loopback)
    except ValueError:
        return False


def _extract_address_host(address: object) -> object:
    if isinstance(address, tuple) and address:
        return address[0]
    return address


def _safe_target_label(target: object) -> str:
    """Sanitize a blocked host/URL label so credentials in query strings or userinfo never leak."""
    raw = str(target)
    if "://" in raw:
        try:
            parsed = urllib.parse.urlsplit(raw)
            host = parsed.hostname or ""
            port = f":{parsed.port}" if parsed.port is not None else ""
            scheme = parsed.scheme or "url"
            return redact_secrets(f"{scheme}://{host}{port}")
        except ValueError:
            return "<invalid-url>"
    return redact_secrets(raw)


def _raise_blocked(event: str, target: object) -> None:
    label = _safe_target_label(target)
    raise OfflineNetworkBlockedError(
        f"Offline audit hook blocked {event} to {label!r}"
    )


def _check_host_policy(event: str, host: object, *, allow_loopback: bool) -> None:
    if allow_loopback and _is_loopback_host(host):
        return
    _raise_blocked(event, host)


def _is_unix_socket(sock: Any) -> bool:
    af_unix = getattr(socket, "AF_UNIX", None)
    if af_unix is None:
        return False
    try:
        return getattr(sock, "family", None) == af_unix
    except OSError:
        return False


def _offline_audit_hook(event: str, args: tuple[Any, ...]) -> None:
    """Fail-closed ``sys.addaudithook`` callback blocking outbound sockets, DNS, and HTTP."""
    if event == _VERIFY_EVENT:
        if args and isinstance(args[0], list):
            args[0].append(_VERIFY_SENTINEL)
        return
    allow_loopback = _ALLOW_LOOPBACK

    if event in _SOCKET_ADDR_EVENTS:
        sock = args[0] if len(args) >= 1 else None
        address = args[1] if len(args) >= 2 else None
        if _is_unix_socket(sock):
            return
        family = getattr(sock, "family", None)
        if family not in {socket.AF_INET, socket.AF_INET6}:
            _raise_blocked(event, f"family={family!r}")
        if address is None:
            if not allow_loopback:
                _raise_blocked(event, "<connected-socket>")
            try:
                peer = sock.getpeername()
            except OSError:
                _raise_blocked(event, "<unresolvable-peer>")
            _check_host_policy(event, _extract_address_host(peer), allow_loopback=allow_loopback)
            return
        _check_host_policy(event, _extract_address_host(address), allow_loopback=allow_loopback)
        return

    if event in _DNS_EVENTS:
        if event == "socket.getnameinfo":
            target = _extract_address_host(args[0]) if args else None
        else:
            target = args[0] if args else None
        _check_host_policy(event, target, allow_loopback=allow_loopback)
        return

    if event == "urllib.Request":
        url = args[0] if args else ""
        try:
            parsed = urllib.parse.urlsplit(str(url))
        except ValueError:
            _raise_blocked(event, url)
        if (
            allow_loopback
            and parsed.scheme.lower() in {"http", "https"}
            and _is_loopback_host(parsed.hostname)
        ):
            return
        _raise_blocked(event, url)
        return

    if event == "http.client.connect":
        host = args[1] if len(args) >= 2 else None
        _check_host_policy(event, host, allow_loopback=allow_loopback)
        return

    if event in _UNCONDITIONAL_BLOCK_EVENTS:
        host = args[1] if len(args) >= 2 else (args[0] if args else None)
        _raise_blocked(event, host)
        return


def install_offline_audit_hook(*, allow_loopback: bool = False) -> None:
    """Install the irrevocable process-wide offline audit hook.

    Calling this multiple times is idempotent and monotonically strict: once installed
    with ``allow_loopback=False``, subsequent calls cannot weaken the policy to allow
    loopback connections.
    """
    global _HOOK_INSTALLED, _ALLOW_LOOPBACK
    with _STATE_LOCK:
        if not _HOOK_INSTALLED:
            _ALLOW_LOOPBACK = bool(allow_loopback)
            sys.addaudithook(_offline_audit_hook)
            probe: list[object] = []
            sys.audit(_VERIFY_EVENT, probe)
            if _VERIFY_SENTINEL not in probe:
                raise OfflineNetworkBlockedError(
                    "Failed to register irrevocable offline audit hook (declined by existing audit hook)"
                )
            _HOOK_INSTALLED = True
        else:
            # Never weaken an already-installed strict hook.
            _ALLOW_LOOPBACK = _ALLOW_LOOPBACK and bool(allow_loopback)
