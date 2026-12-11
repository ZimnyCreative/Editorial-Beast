"""Local environment diagnostics for Editorial Beast (never reads or prints secret bytes)."""

from __future__ import annotations

import os
import socket
import sys
from pathlib import Path
from urllib.parse import urlsplit

from frontier.config import dotenv_opt_in_hint
from frontier.safety.offline import OfflineNetworkBlockedError


def _probe_loopback(url: str, timeout: float = 0.25) -> dict:
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return {"url": url, "reachable": False, "note": "Invalid URL; probe skipped"}
    if host not in {"127.0.0.1", "localhost", "::1"}:
        return {"url": url, "reachable": False, "note": "Non-loopback probe skipped"}
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"url": url, "reachable": True}
    except OfflineNetworkBlockedError:
        return {"url": url, "reachable": False, "note": "Blocked by --offline mode"}
    except OSError:
        return {"url": url, "reachable": False}


def _secret_file_present(env_var: str, default_path: str) -> bool:
    raw = os.environ.get(env_var, "").strip()
    try:
        candidate = Path(raw or default_path).expanduser()
        return candidate.is_file() and candidate.stat().st_size > 0
    except (OSError, RuntimeError):
        return False


def run_doctor(repo_root: Path | None = None) -> dict:
    """Check Python version, local LLM endpoints, offline replay fixture, and optional key presence."""
    root = (repo_root or Path(__file__).resolve().parents[1]).resolve()
    py_ok = sys.version_info >= (3, 12)
    replay_path = root / "examples" / "replays" / "flagship_editorial_replay.jsonl"
    replay_ok = replay_path.is_file() and replay_path.stat().st_size > 0

    ollama_url = os.environ.get("OLLAMA_API_BASE", "").strip() or "http://127.0.0.1:11434"
    llama_url = os.environ.get("OPENAI_API_BASE", "").strip() or "http://127.0.0.1:8080"
    searxng_url = os.environ.get("SEARXNG_URL", "").strip() or "http://127.0.0.1:8888"

    gemini_present = bool(os.environ.get("GEMINI_API_KEY", "").strip()) or _secret_file_present(
        "GEMINI_API_KEY_FILE", "~/.config/frontier/gemini_api_key",
    )
    keenable_present = bool(os.environ.get("KEENABLE_API_KEY", "").strip()) or _secret_file_present(
        "KEENABLE_API_KEY_FILE", "~/.config/frontier/keenable_api_key",
    )
    tavily_present = bool(os.environ.get("TAVILY_API_KEY", "").strip()) or _secret_file_present(
        "TAVILY_API_KEY_FILE", "~/.config/frontier/tavily_api_key",
    )

    hint = dotenv_opt_in_hint()

    return {
        "ok": py_ok and replay_ok,
        "hints": [hint] if hint else [],
        "python": {
            "version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "ok": py_ok,
        },
        "local_backends": {
            "ollama": _probe_loopback(ollama_url),
            "llama_cpp": _probe_loopback(llama_url),
            "searxng": _probe_loopback(searxng_url),
        },
        "replay_fixture": {
            "path": str(replay_path),
            "ok": replay_ok,
        },
        "credentials": {
            "gemini_api_key_present": gemini_present,
            "keenable_api_key_present": keenable_present,
            "tavily_api_key_present": tavily_present,
            "note": "Checked presence/stat only; secret bytes are never read or echoed.",
        },
    }
