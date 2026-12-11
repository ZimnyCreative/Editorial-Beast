"""Explicit workspace configuration and live-only credential loading."""

import math
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from frontier._files import (
    assert_non_symlink_dir,
    assert_path_within,
    directory_fd,
    open_regular_at,
    read_file,
)
from frontier.safety.budget import CompetitionCaps, ModelPricing

BACKENDS = ("mock", "replay", "gemini-api", "ollama", "openai-compatible")
SEARCH_BACKENDS = (
    "local",
    "searxng",
    "keenable-public",
    "keenable",
    "keenable-airlock",
    "tavily",
    "google-grounding",
    "federal-register",
)
BEATS = ("auto", "politics", "markets", "culture", "law", "science", "tech", "general")
MODES = ("stateless", "evolving")
THINKING_LEVELS = frozenset({"minimal", "low", "medium", "high"})
DEFAULT_GEMINI_HOST = "generativelanguage.googleapis.com"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434/v1/chat/completions"
DEFAULT_OLLAMA_MODEL = "qwen2.5:14b"
DEFAULT_OPENAI_COMPAT_URL = "http://127.0.0.1:8080/v1/chat/completions"
DEFAULT_SEARXNG_URL = "http://127.0.0.1:8888"
DEFAULT_MODEL = "gemini-4-carbon"
MODEL_NAME = re.compile(r"(?:models/)?[A-Za-z0-9][A-Za-z0-9._:/-]*\Z")
_DEFAULT_KEY_FILE = "~/.config/frontier/gemini_api_key"
_DEFAULT_KEENABLE_KEY_FILE = "~/.config/frontier/keenable_api_key"
_DEFAULT_TAVILY_KEY_FILE = "~/.config/frontier/tavily_api_key"
_PRICING_KEYS = tuple(f"FRONTIER_PRICE_{label}_PER_1M_USD"
                      for label in ("INPUT", "OUTPUT", "THINKING", "CACHED_INPUT"))


def _dotenv(path: Path) -> dict[str, str]:
    values = {}
    with read_file(path) as source:
        raw = source.read(64 * 1024 + 1)
    if len(raw) > 64 * 1024:
        raise ValueError("Dotenv file exceeds 64 KiB")
    for line_number, line in enumerate(raw.decode("utf-8-sig").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, value = line.removeprefix("export ").partition("=")
        name = name.strip()
        value = value.strip()
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name):
            raise ValueError(f"Invalid dotenv assignment at line {line_number}")
        if value.startswith(('"', "'")):
            match = re.fullmatch(r"""(["'])(.*?)\1\s*(?:#.*)?""", value)
            if not match:
                raise ValueError(f"Invalid dotenv quoting at line {line_number}")
            value = match[2]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        values[name] = value
    return values


DOTENV_OPT_IN_HINT = "Found ./.env — pass --env-file .env to opt in"


def dotenv_opt_in_hint(env_file: Path | None = None) -> str:
    """Hint text when an un-opted ``./.env`` exists. Stats the file only; it is never opened or loaded."""
    if env_file is not None:
        return ""
    try:
        return DOTENV_OPT_IN_HINT if (Path.cwd() / ".env").is_file() else ""
    except OSError:
        return ""


def _load_key(path_value: str, workspace: Path, *, label: str = "GEMINI_API_KEY_FILE") -> str:
    if not path_value:
        return ""
    try:
        path = Path(path_value).expanduser()
        if not path.is_absolute():
            path = assert_path_within(path, workspace)
        with directory_fd(path.parent) as parent:
            fd = open_regular_at(parent, path.name, os.O_RDONLY)
            with os.fdopen(fd, "rb") as key_file:
                info = os.fstat(key_file.fileno())
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                    raise ValueError(f"{label} must be owned by the user with mode 600")
                raw = key_file.read(4097)
    except FileNotFoundError:
        return ""
    except (OSError, RuntimeError):
        raise ValueError(f"{label} must be a readable regular file without symlinks") from None
    if len(raw) > 4096:
        raise ValueError(f"{label} is too large")
    try:
        return raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ValueError(f"{label} contains invalid key characters") from None


def _bool(value: str) -> bool:
    lookup = {"true": True, "false": False, "1": True, "0": False,
              "yes": True, "no": False, "on": True, "off": False}
    try:
        return lookup[value.casefold()]
    except KeyError:
        raise ValueError("FRONTIER_ENABLE_SEARCH_GROUNDING must be a boolean") from None


def trusted_governing_intent(value):
    """Accept an operator or pack-manifest intent. Corpus text is never a source."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("Governing intent must come from trusted config")
    prompt = value.get("prompt")
    limit = value.get("max_words")
    if (not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 300
            or any(char in prompt for char in "\r\n")):
        raise ValueError("Governing intent must come from trusted config")
    if type(limit) is not int or not 1 <= limit <= 400:
        raise ValueError("Governing intent must come from trusted config")
    return {"prompt": prompt.strip(), "max_words": limit}


def _numeric(get, setting, default, parse):
    try:
        return parse(get(setting, str(default)))
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"Invalid numeric setting {setting}") from None


@dataclass(frozen=True)
class FrontierConfig:
    workspace_root: Path = field(default_factory=Path.cwd)
    backend: str = "mock"
    model: str = DEFAULT_MODEL
    api_base: str = ""
    openai_api_key: str = field(default="", repr=False, compare=False)
    search_backend: str = "local"
    searxng_url: str = DEFAULT_SEARXNG_URL
    keenable_api_key: str = field(default="", repr=False, compare=False)
    tavily_api_key: str = field(default="", repr=False, compare=False)
    thinking_level: str | None = None
    thinking_budget: int | None = None
    gemini_api_key: str = field(default="", repr=False, compare=False)
    enable_search_grounding: bool = False
    max_run_cost_usd: float = 1.0
    max_total_cost_usd: float = 35.0
    max_run_tokens: int = 120_000
    max_llm_calls: int = 12
    max_steps: int = 40
    step_timeout_sec: float = 180
    call_timeout_sec: float | None = None
    allowed_domains: frozenset[str] = frozenset({DEFAULT_GEMINI_HOST})
    state_dir: Path = Path("state")
    output_dir: Path = Path("output")
    traces_dir: Path = Path("traces")
    site_dir: Path = Path("site")
    voice: str = "frontier"
    beat: str = "auto"
    mode: str = "stateless"
    memory_dir: Path | None = None
    profile_path: Path | None = None
    subscription_dir: Path | None = None
    monthly_hard_cap_usd: float = 70.0
    monthly_target_alert_usd: float = 35.0
    daily_pacing_cap_usd: float = 2.50
    per_topic_cap_usd: float = 0.25
    drmax_subcap_usd: float = 35.0
    pricing: ModelPricing | None = None
    reviewer_name: str = "Human Editor"
    governing_intent: dict | None = None

    def __post_init__(self):
        raw_root = Path(self.workspace_root)
        root = raw_root.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("Workspace root must be a directory")
        object.__setattr__(self, "workspace_root", root)
        for field_name in ("state_dir", "output_dir", "traces_dir", "site_dir"):
            value = assert_path_within(getattr(self, field_name), raw_root)
            if value == root:
                raise ValueError(f"{field_name} must be below the workspace root")
            object.__setattr__(self, field_name, value)
        roots = (self.state_dir, self.output_dir, self.traces_dir, self.site_dir)
        if any(left.is_relative_to(right) or right.is_relative_to(left)
               for index, left in enumerate(roots) for right in roots[index + 1:]):
            raise ValueError("State, output, trace, and site directories must be separate")
        if self.backend not in BACKENDS:
            raise ValueError("Unknown FRONTIER_BACKEND")
        if self.search_backend not in SEARCH_BACKENDS:
            raise ValueError("Unknown FRONTIER_SEARCH_BACKEND")
        if self.beat not in BEATS:
            raise ValueError(f"Unknown FRONTIER_BEAT (choose from {BEATS})")
        if self.mode not in MODES:
            raise ValueError(f"Unknown FRONTIER_MODE (choose from {MODES})")
        if self.memory_dir is not None:
            raw_mem = Path(self.memory_dir)
            if ".." in raw_mem.parts:
                raise ValueError("Parent traversal in memory_dir")
            mem_candidate = raw_mem if raw_mem.is_absolute() else (raw_root / raw_mem)
            mem_path = assert_non_symlink_dir(mem_candidate)
            if not raw_mem.is_absolute():
                mem_path = assert_path_within(mem_path, raw_root)
            if mem_path == root or any(
                mem_path.is_relative_to(other) or other.is_relative_to(mem_path)
                for other in (self.output_dir, self.traces_dir, self.site_dir)
            ):
                raise ValueError("memory_dir must be separate from workspace root, output, traces, and site")
            object.__setattr__(self, "memory_dir", mem_path)
        elif self.mode == "evolving":
            default_mem = assert_non_symlink_dir(self.state_dir / "memory")
            if default_mem == root or any(
                default_mem.is_relative_to(other) or other.is_relative_to(default_mem)
                for other in (self.output_dir, self.traces_dir, self.site_dir)
            ):
                raise ValueError("memory_dir must be separate from workspace root, output, traces, and site")
        if not MODEL_NAME.fullmatch(self.model):
            raise ValueError("Invalid GEMINI_MODEL identifier")
        if self.thinking_level is None and self.thinking_budget is None:
            object.__setattr__(self, "thinking_level", "low")
        if self.thinking_level is not None:
            normalized_level = self.thinking_level.strip().lower()
            if normalized_level not in THINKING_LEVELS:
                raise ValueError(f"Invalid GEMINI_THINKING_LEVEL (choose from {sorted(THINKING_LEVELS)})")
            object.__setattr__(self, "thinking_level", normalized_level)
        if self.thinking_budget is not None and (
            (type(self.thinking_budget) is not int or self.thinking_budget < 0)
            or self.thinking_level
        ):
            raise ValueError("Configure one thinking level or a non-negative thinking budget")
        reviewer = (self.reviewer_name or "").strip() or "Human Editor"
        if len(reviewer) > 120 or "\n" in reviewer or "\r" in reviewer:
            raise ValueError("Invalid FRONTIER_REVIEWER_NAME")
        object.__setattr__(self, "reviewer_name", reviewer)
        for value in (
            self.max_run_cost_usd, self.max_total_cost_usd, self.step_timeout_sec,
            self.monthly_hard_cap_usd, self.monthly_target_alert_usd,
            self.daily_pacing_cap_usd, self.per_topic_cap_usd, self.drmax_subcap_usd,
        ):
            if not math.isfinite(value) or value < 0:
                raise ValueError("Costs and timeout must be finite and non-negative")
        self.competition_caps()
        if not self.step_timeout_sec:
            raise ValueError("Step timeout must be positive")
        if self.call_timeout_sec is None:
            derived_call = max(1.0, min(110.0, self.step_timeout_sec - 10.0)) if self.step_timeout_sec > 10.0 else self.step_timeout_sec
            object.__setattr__(self, "call_timeout_sec", derived_call)
        else:
            if not math.isfinite(self.call_timeout_sec) or self.call_timeout_sec <= 0:
                raise ValueError("call_timeout_sec must be finite and positive")
            if self.step_timeout_sec > 10.0 and self.call_timeout_sec > self.step_timeout_sec - 10.0:
                raise ValueError("call_timeout_sec must be <= step_timeout_sec - 10")
        for value in (self.max_run_tokens, self.max_llm_calls, self.max_steps):
            if type(value) is not int or value < 0:
                raise ValueError("Execution limits must be non-negative integers")
        if self.backend != "gemini-api" and self.search_backend != "google-grounding":
            object.__setattr__(self, "gemini_api_key", "")
        if self.gemini_api_key and not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,4096}", self.gemini_api_key):
            raise ValueError("GEMINI_API_KEY contains invalid header characters")
        if self.keenable_api_key and not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,4096}", self.keenable_api_key):
            raise ValueError("KEENABLE_API_KEY contains invalid header characters")
        if self.tavily_api_key and not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,4096}", self.tavily_api_key):
            raise ValueError("TAVILY_API_KEY contains invalid header characters")
        object.__setattr__(self, "governing_intent", trusted_governing_intent(self.governing_intent))

    @classmethod
    def load(cls, *, workspace_root: Path | None = None, env_file: Path | None = None,
             backend: str | None = None, **overrides):
        root = Path(workspace_root or Path.cwd()).resolve(strict=True)
        values = _dotenv(assert_path_within(env_file, root)) if env_file is not None else {}

        def get(name, default=""):
            return os.environ.get(name, values.get(name, default))

        kind = (backend or "").strip() or (get("FRONTIER_BACKEND", "mock") or "").strip() or "mock"
        search_backend = overrides.get("search_backend") or get("FRONTIER_SEARCH_BACKEND", "local")
        key = ""
        if kind == "gemini-api" or search_backend == "google-grounding":
            key = _load_key(get("GEMINI_API_KEY_FILE", _DEFAULT_KEY_FILE), root, label="GEMINI_API_KEY_FILE")
            key = key or get("GEMINI_API_KEY").strip()
            if not key:
                label = "gemini-api" if kind == "gemini-api" else "google-grounding"
                hint = dotenv_opt_in_hint(env_file)
                raise ValueError(
                    f"Set GEMINI_API_KEY_FILE or GEMINI_API_KEY for {label}" + (f". {hint}" if hint else "")
                )
        keenable_key = ""
        if search_backend in {"keenable", "keenable-airlock"}:
            keenable_key = _load_key(
                get("KEENABLE_API_KEY_FILE", _DEFAULT_KEENABLE_KEY_FILE), root, label="KEENABLE_API_KEY_FILE",
            )
            keenable_key = keenable_key or get("KEENABLE_API_KEY").strip()
        tavily_key = ""
        if search_backend == "tavily":
            tavily_key = _load_key(
                get("TAVILY_API_KEY_FILE", _DEFAULT_TAVILY_KEY_FILE), root, label="TAVILY_API_KEY_FILE",
            )
            tavily_key = tavily_key or get("TAVILY_API_KEY").strip()
        default_model = DEFAULT_OLLAMA_MODEL if kind == "ollama" else DEFAULT_MODEL
        model_val = get("OLLAMA_MODEL" if kind == "ollama" else "GEMINI_MODEL", "") or get("FRONTIER_MODEL", "") or default_model
        default_api_base = (DEFAULT_OLLAMA_URL if kind == "ollama" else
                            DEFAULT_OPENAI_COMPAT_URL if kind == "openai-compatible" else "")
        api_base = get("FRONTIER_API_BASE") or get("OPENAI_API_BASE") or get("OLLAMA_API_BASE") or default_api_base
        pricing = None
        if any(get(name) for name in _PRICING_KEYS):
            pricing = ModelPricing(*(_numeric(get, name, "", float) for name in _PRICING_KEYS))
        config = {
            "workspace_root": root, "backend": kind, "model": model_val,
            "api_base": api_base, "openai_api_key": get("OPENAI_API_KEY").strip(),
            "search_backend": search_backend,
            "searxng_url": get("SEARXNG_URL", DEFAULT_SEARXNG_URL),
            "keenable_api_key": keenable_key,
            "tavily_api_key": tavily_key,
            "thinking_level": get("GEMINI_THINKING_LEVEL") or None,
            "thinking_budget": (_numeric(get, "GEMINI_THINKING_BUDGET", "", int)
                                if get("GEMINI_THINKING_BUDGET") else None),
            "gemini_api_key": key, "pricing": pricing,
            "enable_search_grounding": _bool(get("FRONTIER_ENABLE_SEARCH_GROUNDING", "false")),
            "allowed_domains": frozenset(domain.strip().lower() for domain in
                                         get("FRONTIER_ALLOWED_DOMAINS", DEFAULT_GEMINI_HOST).split(",") if domain.strip()),
            "reviewer_name": get("FRONTIER_REVIEWER_NAME", "Human Editor"),
            "beat": (get("FRONTIER_BEAT", "auto") or "auto").strip().lower(),
            "mode": (get("FRONTIER_MODE", "stateless") or "stateless").strip().lower(),
            "memory_dir": Path(get("FRONTIER_MEMORY_DIR")) if get("FRONTIER_MEMORY_DIR") else None,
        }
        for name, default, parse in (
            ("max_run_cost_usd", 1.0, float), ("max_total_cost_usd", 35.0, float),
            ("max_run_tokens", 120_000, int), ("max_llm_calls", 12, int),
            ("max_steps", 40, int), ("step_timeout_sec", 180, float),
            ("monthly_hard_cap_usd", 70.0, float), ("monthly_target_alert_usd", 35.0, float),
            ("daily_pacing_cap_usd", 2.50, float), ("per_topic_cap_usd", 0.25, float),
            ("drmax_subcap_usd", 35.0, float),
        ):
            config[name] = _numeric(get, f"FRONTIER_{name.upper()}", default, parse)
        for name in ("state", "output", "traces", "site"):
            config[f"{name}_dir"] = Path(get(f"FRONTIER_{name.upper()}_DIR", name))
        # Explicit CLI/override --thinking-level clears an ambient GEMINI_THINKING_BUDGET.
        if overrides.get("thinking_level") is not None and overrides.get("thinking_budget") is None:
            config["thinking_budget"] = None
        if overrides.get("thinking_budget") is not None and overrides.get("thinking_level") is None:
            config["thinking_level"] = None
        config.update({name: value for name, value in overrides.items() if value is not None})
        return cls(**config)

    def competition_caps(self) -> CompetitionCaps:
        return CompetitionCaps(
            monthly_hard_cap_usd=self.monthly_hard_cap_usd,
            monthly_target_alert_usd=self.monthly_target_alert_usd,
            daily_pacing_cap_usd=self.daily_pacing_cap_usd,
            per_topic_cap_usd=self.per_topic_cap_usd,
            drmax_subcap_usd=self.drmax_subcap_usd,
        )

    @property
    def effective_memory_dir(self) -> Path | None:
        if self.mode != "evolving":
            return None
        return self.memory_dir if self.memory_dir is not None else (self.state_dir / "memory")

    def workspace_path(self, path: Path) -> Path:
        return assert_path_within(path, self.workspace_root)

    def trace_path(self, path: Path) -> Path:
        return assert_path_within(path, self.traces_dir)
