"""Loader for grounded dual voice specs (polemicist and explainer) and frozen specimens."""

import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from frontier._files import read_file
from frontier.contracts import VOICES

_INFLUENCE_LINE = re.compile(r"^-\s+([^:]+):\s*(\d+)%\s*[—–-]\s*(.+)$")
_SPECIMEN_HEADING = re.compile(r"(?im)^##\s+Frozen Specimens\s*$")
_REVISION_DESK_MARKER = "<!-- revision-desk -->"


@dataclass(frozen=True)
class VoiceProfile:
    name: str
    influences: tuple[str, ...]
    influence_weights: dict[str, int]
    top_influence: str
    specimens: tuple[str, ...]
    raw_markdown: str
    draft_markdown: str = ""
    revision_markdown: str = ""


def _read_voice_markdown(voice_name: str) -> str:
    if voice_name not in VOICES:
        raise ValueError(f"Unknown voice {voice_name!r}; expected one of {VOICES}")
    filename = f"{voice_name}.md"
    disk_path = Path(__file__).resolve().parent.parent.parent / "prompts" / "voices" / filename
    try:
        with read_file(disk_path) as handle:
            return handle.read().decode("utf-8")
    except FileNotFoundError:
        return resources.files("frontier._prompts").joinpath("voices", filename).read_text(encoding="utf-8")


def load_voice_profile(voice_name: str) -> VoiceProfile:
    """Load and parse one of the two grounded voice specifications and its frozen specimens."""
    raw = _read_voice_markdown(voice_name)
    weights: dict[str, int] = {}
    for line in raw.splitlines():
        match = _INFLUENCE_LINE.match(line.strip())
        if match:
            weights[match.group(1).strip()] = int(match.group(2))
    if not weights:
        raise ValueError(f"Voice spec {voice_name!r} has no parsed influence weights")
    if sum(weights.values()) != 100:
        raise ValueError(f"Voice spec {voice_name!r} influence weights must sum to 100")

    draft_part, marker, rev_part = raw.partition(_REVISION_DESK_MARKER)
    draft_md = draft_part.strip()
    revision_md = rev_part.strip() if marker else ""

    parts = _SPECIMEN_HEADING.split(draft_md, maxsplit=1)
    if len(parts) != 2:
        raise ValueError(f"Voice spec {voice_name!r} is missing a '## Frozen Specimens' section")
    specimens = tuple(
        block.strip()
        for block in re.split(r"\n\s*\n", parts[1].strip())
        if block.strip() and not block.lstrip().startswith(("#", ">"))
    )
    if len(specimens) < 2:
        raise ValueError(f"Voice spec {voice_name!r} requires at least 2 frozen specimen paragraphs")

    top = max(weights.items(), key=lambda item: item[1])[0]
    return VoiceProfile(
        name=voice_name,
        influences=tuple(weights.keys()),
        influence_weights=weights,
        top_influence=top,
        specimens=specimens,
        raw_markdown=raw,
        draft_markdown=draft_md,
        revision_markdown=revision_md,
    )
