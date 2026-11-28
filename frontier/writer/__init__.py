"""Dual editorial voices (polemicist and explainer) and draft composition."""

from frontier.writer.composer import ComposedDraft, build_voice_prompt, compose_draft
from frontier.writer.voices import VoiceProfile, load_voice_profile

__all__ = [
    "ComposedDraft",
    "VoiceProfile",
    "build_voice_prompt",
    "compose_draft",
    "load_voice_profile",
]
