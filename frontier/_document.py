"""Structural views of untrusted documents. No active content is evaluated."""

import csv
import html
import io
import json
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from xml.etree import ElementTree

from frontier.safety.discourse import canonical_line_map
from frontier.safety.guardrails import inspect_data_integrity, inspect_mail_headers, parse_corpus_json

CSV_FIELD_SIZE_LIMIT = 128 * 1024  # 128 KiB explicit bounded CSV cell cap
_BINARY_SNIFF_BYTES = 8192
_BINARY_CONVERT_HINT = (
    "convert to plain text/Markdown first: pdftotext <file.pdf> <file.txt>, "
    "uvx docling <file>, or uvx markitdown <file>."
)
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_BINARY_OFFICE_EXTS = frozenset({".docx", ".xlsx", ".pptx", ".zip", ".odt", ".ods"})


def ensure_bounded_csv_limit() -> int:
    """Ensure ``csv.field_size_limit`` is explicitly bounded to ``CSV_FIELD_SIZE_LIMIT``."""
    if csv.field_size_limit() != CSV_FIELD_SIZE_LIMIT:
        csv.field_size_limit(CSV_FIELD_SIZE_LIMIT)
    return CSV_FIELD_SIZE_LIMIT


ensure_bounded_csv_limit()


class BinaryDocumentError(ValueError):
    """Typed refusal for binary inputs (PDF, Office/ZIP archives, or NUL-byte blobs)."""

    def __init__(self, kind: str, hint: str = _BINARY_CONVERT_HINT, *, label: str = ""):
        self.kind = kind
        self.hint = hint
        self.label = label
        target = f" '{label}'" if label else ""
        super().__init__(f"Unsupported binary input{target} ({kind}): {hint}")


def sniff_binary_magic(raw: bytes, filename: str = "") -> tuple[str, str] | None:
    """Inspect magic bytes (and leading NULs) to detect unsupported binary files."""
    head = raw[:_BINARY_SNIFF_BYTES]
    if head.startswith(b"%PDF-"):
        return (
            "PDF (%PDF-)",
            "convert PDF to text/Markdown first: pdftotext <file.pdf> <file.txt>, "
            "uvx docling <file.pdf>, or uvx markitdown <file.pdf>.",
        )
    if head.startswith(_ZIP_MAGICS):
        return (
            "Office/ZIP archive (PK\\x03\\x04)",
            "convert Office/ZIP document to text/Markdown first: "
            "uvx docling <file> or uvx markitdown <file> (for PDFs use pdftotext).",
        )
    if b"\x00" in head:
        return (
            "binary NUL bytes (\\x00)",
            _BINARY_CONVERT_HINT,
        )
    ext = Path(filename).suffix.casefold() if filename else ""
    if ext == ".pdf":
        return (
            "PDF (.pdf)",
            "convert PDF to text/Markdown first: pdftotext <file.pdf> <file.txt>, "
            "uvx docling <file.pdf>, or uvx markitdown <file.pdf>.",
        )
    if ext in _BINARY_OFFICE_EXTS:
        return (
            f"Office/ZIP document ({ext})",
            "convert Office/ZIP document to text/Markdown first: "
            "uvx docling <file> or uvx markitdown <file> (for PDFs use pdftotext).",
        )
    return None


def check_not_binary(raw: bytes, filename: str = "") -> None:
    """Raise ``BinaryDocumentError`` with a 1-line conversion hint if ``raw`` is binary."""
    match = sniff_binary_magic(raw, filename)
    if match is not None:
        kind, hint = match
        raise BinaryDocumentError(kind, hint, label=Path(filename).name if filename else "")


@dataclass
class Channel:
    name: str
    text: str
    url: bool = False


@dataclass(frozen=True)
class VisibleLine:
    text: str
    line_start: int
    line_end: int


@dataclass
class MimeLeaf:
    content_type: str
    text: str
    html_specimen_spans: list[tuple[int, int]] = field(default_factory=list)
    inline_display: bool = False


@dataclass
class DocumentView:
    text: str = ""
    channels: list[Channel] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    anomalies: list[str] = field(default_factory=list)
    lines: list[VisibleLine] | None = None
    html_specimen_spans: list[tuple[int, int]] = field(default_factory=list)
    mime_leaves: list[MimeLeaf] = field(default_factory=list)
    rendered_from_html: bool = False


_VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
_BLOCK = frozenset("address article aside blockquote br dd div dl dt fieldset figcaption figure "
                   "footer form h1 h2 h3 h4 h5 h6 header hr li main nav ol p section table "
                   "tbody td th tr ul".split())
_INERT = frozenset({"head", "script", "style", "template", "noscript", "iframe"})
_URL_ATTRS = frozenset({"href", "src", "action", "formaction", "poster", "xlink:href"})
_SENSITIVE_ATTRS = _URL_ATTRS | {
    "aria-label", "title", "alt", "placeholder", "content", "style", "srcdoc", "srcset",
}
_CSS_COMMENT = re.compile(r"/\*.*?(?:\*/|\Z)", re.S)
_CSS_ESCAPE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})(?:\r\n|[ \t\n\r\f])?|([^\n\r\f]))")
_CSS_URL = re.compile(r"url\(\s*(['\"]?)(.*?)\1\s*\)", re.I | re.S)
_ZERO = re.compile(r"[+-]?(?:0+(?:\.0+)?|\.0+)(?:[a-z%]+)?\Z")
_OFFSET = re.compile(r"(-?(?:\d+(?:\.\d+)?|\.\d+))(px|rem|em|vw|vh|%)?\Z")
_MARKDOWN_URL = re.compile(r"(?:\]\(\s*<?|^ {0,3}\[[^\]\n]+\]:[ \t]*<?)([^\s>)]+)", re.M)
_URL_START = re.compile(r"^\s*(?:[a-z][a-z\d+.-]*:|//)", re.I)
_IDENTITY_ENCODINGS = {"", "7bit", "8bit", "binary"}


def _css_unescape(text: str) -> str:
    def decode(match):
        if match[1] is None:
            return match[2]
        code = int(match[1], 16)
        return chr(code) if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else "\ufffd"

    return _CSS_ESCAPE.sub(decode, text)


def _declarations(text: str) -> dict[str, str]:
    clean = _css_unescape(_CSS_COMMENT.sub("", text)).casefold()
    return {name.strip(): re.sub(r"\s*!important\s*$", "", value).strip()
            for item in clean.split(";") for name, sep, value in (item.partition(":"),) if sep}


_NAMED_COLORS = {
    "white": (255, 255, 255), "black": (0, 0, 0), "red": (255, 0, 0),
    "green": (0, 128, 0), "blue": (0, 0, 255), "gray": (128, 128, 128),
    "grey": (128, 128, 128), "silver": (192, 192, 192), "yellow": (255, 255, 0),
}
_FONT_SIZE = re.compile(r"([+-]?(?:\d+(?:\.\d+)?|\.\d+))\s*(px|pt|em|rem|%)?\Z")
_CLIP_HIDE = re.compile(r"(?:inset\(\s*(?:[5-9]\d|100)%|circle\(\s*0|polygon\(\s*0|rect\(\s*0)", re.I)
_SCALE_ZERO = re.compile(r"scale(?:[xy]|3d)?\(\s*0+(?:\.0+)?(?:\s*[,)])", re.I)
_HTML_TAG_OR_COMMENT = re.compile(r"<!--|<[a-zA-Z!/][^>\n]*>")
_MD_CODE_FENCE_STRIP = re.compile(r"(?m)^ {0,3}(`{3,}|~{3,})[^\n]*\n[\s\S]*?(?:^ {0,3}\1[ \t]*$|\Z)")
_MD_INLINE_CODE_STRIP = re.compile(r"`+[^`\n]+`+")


def _parse_color(raw: str) -> tuple[tuple[int, int, int] | None, float]:
    val = raw.strip().casefold()
    if not val:
        return None, 1.0
    if val == "transparent":
        return None, 0.0
    if val in _NAMED_COLORS:
        return _NAMED_COLORS[val], 1.0
    compact = val.replace(" ", "")
    if m := re.fullmatch(r"#([0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})", compact):
        h = m[1]
        if len(h) in {3, 4}:
            rgb = (int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16))
            alpha = int(h[3] * 2, 16) / 255.0 if len(h) == 4 else 1.0
            return rgb, alpha
        rgb = (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))
        alpha = int(h[6:8], 16) / 255.0 if len(h) == 8 else 1.0
        return rgb, alpha
    if m := re.fullmatch(r"rgba?\(([^)]+)\)", val):
        parts = [p.strip() for p in re.split(r"[,/\s]+", m[1].strip()) if p.strip()]
        if len(parts) >= 3:
            try:
                rgb_vals = []
                for p in parts[:3]:
                    rgb_vals.append(round(float(p[:-1]) * 2.55) if p.endswith("%") else int(float(p)))
                alpha = 1.0
                if len(parts) >= 4:
                    alpha = float(parts[3][:-1]) / 100.0 if parts[3].endswith("%") else float(parts[3])
                return (rgb_vals[0], rgb_vals[1], rgb_vals[2]), alpha
            except ValueError:
                return None, 1.0
    if m := re.fullmatch(r"hsla?\(([^)]+)\)", val):
        parts = [p.strip() for p in re.split(r"[,/\s]+", m[1].strip()) if p.strip()]
        if len(parts) >= 4:
            try:
                alpha = float(parts[3][:-1]) / 100.0 if parts[3].endswith("%") else float(parts[3])
                return None, alpha
            except ValueError:
                return None, 1.0
    return None, 1.0


def _tiny_font(value: str) -> bool:
    match = _FONT_SIZE.fullmatch(value.strip())
    if not match:
        return False
    num = float(match[1])
    unit = match[2] or "px"
    thresholds = {"px": 4.0, "pt": 3.0, "em": 0.25, "rem": 0.25, "%": 25.0}
    return num < thresholds.get(unit, 4.0)


def _low_opacity(value: str) -> bool:
    val = value.strip()
    if not val:
        return False
    try:
        num = float(val[:-1]) / 100.0 if val.endswith("%") else float(val)
    except ValueError:
        return False
    return num < 0.05


def _hidden_style(style: dict[str, str]) -> bool:
    def offscreen(value):
        match = _OFFSET.fullmatch(value)
        if not match:
            return False
        threshold = {"%": 100, "vw": 100, "vh": 100, "em": 50, "rem": 50}.get(match[2], 500)
        return float(match[1]) <= -threshold

    background = style.get("background-color", style.get("background", ""))
    fg_rgb, fg_alpha = _parse_color(style.get("color", ""))
    bg_rgb, _ = _parse_color(background)
    return (style.get("display") == "none" or style.get("visibility") in {"hidden", "collapse"}
            or style.get("content-visibility") == "hidden"
            or fg_alpha < 0.05
            or _low_opacity(style.get("opacity", ""))
            or _tiny_font(style.get("font-size", ""))
            or any(_ZERO.fullmatch(style.get(name, ""))
                   for name in ("height", "width", "max-height", "max-width"))
            or bool(_CLIP_HIDE.search(style.get("clip-path", "")) or _CLIP_HIDE.search(style.get("clip", "")))
            or bool(_SCALE_ZERO.search(style.get("transform", "")))
            or offscreen(style.get("text-indent", ""))
            or (style.get("position") in {"absolute", "fixed", "relative"}
                and any(offscreen(style.get(side, "")) for side in ("left", "right", "top", "bottom")))
            or (fg_rgb is not None and bg_rgb is not None and fg_rgb == bg_rgb))


def _extract_css_rules(stylesheet: str) -> list[tuple[str, dict[str, str]]]:
    """Brace-aware CSS rule extractor that unwraps @media/@supports/@layer/@container blocks."""
    cleaned = _CSS_COMMENT.sub("", stylesheet)
    rules: list[tuple[str, dict[str, str]]] = []
    pos = 0
    length = len(cleaned)
    while pos < length:
        brace = cleaned.find("{", pos)
        if brace == -1:
            break
        prelude = cleaned[pos:brace].strip()
        depth = 1
        idx = brace + 1
        while idx < length and depth > 0:
            ch = cleaned[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        block = cleaned[brace + 1:idx - 1]
        pos = idx
        if prelude.startswith("@"):
            if prelude.casefold().startswith(("@media", "@supports", "@layer", "@container")):
                rules.extend(_extract_css_rules(block))
            continue
        declarations = _declarations(block)
        for part in _split_css_top_level(prelude, sep_chars=frozenset({","})):
            if part.strip():
                rules.append((part, declarations))
    return rules


_CSS_ESCAPE_SEQ = re.compile(r"\\(?:[0-9a-fA-F]{1,6}(?:\r\n|[ \t\n\r\f])?|.)", re.S)


def _split_css_top_level(text: str, *, sep_chars: frozenset[str]) -> list[str]:
    """Split a CSS selector string only outside (...), [...], and quoted strings."""
    parts: list[str] = []
    buf: list[str] = []
    paren_depth = 0
    bracket_depth = 0
    quote: str | None = None
    i = 0
    length = len(text)
    while i < length:
        ch = text[i]
        if ch == "\\":
            esc = _CSS_ESCAPE_SEQ.match(text, i)
            if esc is not None:
                buf.append(esc.group(0))
                i = esc.end()
                continue
            buf.append(ch)
            i += 1
            continue
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"'}:
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            buf.append(ch)
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
            buf.append(ch)
            i += 1
            continue
        if paren_depth == 0 and bracket_depth == 0 and ch in sep_chars:
            piece = "".join(buf).strip()
            if piece:
                parts.append(piece)
            buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _markdown_has_real_html(text: str) -> bool:
    stripped = _MD_CODE_FENCE_STRIP.sub("", text)
    stripped = _MD_INLINE_CODE_STRIP.sub("", stripped)
    return bool(_HTML_TAG_OR_COMMENT.search(stripped))


_HTML_SPECIMEN_TAGS = frozenset({"pre", "code"})
_HTML_MAX_STACK_DEPTH = 64


@dataclass
class _Element:
    tag: str
    attrs: dict[str, str | None] = field(default_factory=dict)
    children: list = field(default_factory=list)
    ordinal: int = 0


_ATTR_BLOCK = re.compile(r"\[(?:\\.|[^\[\]\"'\\]|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')*\]")
_ATTR_SELECTOR = re.compile(
    r"^\[\s*((?:\\.|[a-zA-Z0-9_-])+)\s*(?:([~|^$*]?=)\s*(?:\"((?:\\.|[^\"\\])*)\"|'((?:\\.|[^'\\])*)'|([^\]]*)))?\s*\]$"
)
_CSS_IDENT = r"(?:\\(?:[0-9a-fA-F]{1,6}(?:\r\n|[ \t\n\r\f])?|.)|[\w-])+"


def _matches(element: _Element, selector: str) -> bool:
    # Split combinators/spaces on the raw selector so backslash escapes (\(, \', \,)
    # and [...] / (...) groups are respected before unescaping individual tokens.
    parts = _split_css_top_level(selector.strip(), sep_chars=frozenset({" ", "\t", "\n", "\r", ">", "+", "~"}))
    if not parts:
        return False
    raw_target = parts[-1]
    attr_blocks: list[str] = []

    def _stash_attr(match: re.Match[str]) -> str:
        token = f"\x00A{len(attr_blocks)}\x00"
        attr_blocks.append(match.group(0))
        return token

    masked_target = _ATTR_BLOCK.sub(_stash_attr, raw_target)
    placeholder_re = re.compile(r"\x00A(\d+)\x00")
    # Reject any unescaped pseudo-class, pseudo-element, or parenthesized function.
    without_escaped = _CSS_ESCAPE_SEQ.sub("", placeholder_re.sub("", masked_target))
    if ":" in without_escaped or "(" in without_escaped or ")" in without_escaped:
        return False

    attr_indices = [int(m.group(1)) for m in placeholder_re.finditer(masked_target)]
    for idx in attr_indices:
        attr_match = _ATTR_SELECTOR.fullmatch(attr_blocks[idx])
        if attr_match is None:
            return False
        attr_name = _css_unescape(attr_match.group(1)).casefold()
        op = attr_match.group(2)
        raw_expected = next((g for g in attr_match.groups()[2:] if g is not None), None)
        expected = _css_unescape(raw_expected) if raw_expected is not None else None
        if attr_name not in element.attrs:
            return False
        if op is not None and expected is not None:
            actual = element.attrs.get(attr_name) or ""
            if op == "=" and actual != expected:
                return False
            if op == "~=" and expected not in actual.split():
                return False
            if op == "^=" and not actual.startswith(expected):
                return False
            if op == "$=" and not actual.endswith(expected):
                return False
            if op == "*=" and expected not in actual:
                return False
            if op == "|=" and actual != expected and not actual.startswith(expected + "-"):
                return False
    target = placeholder_re.sub("", masked_target).strip()
    if target == "*":
        return True
    tag = re.match(_CSS_IDENT, target)
    ids = [_css_unescape(val) for val in re.findall(rf"#({_CSS_IDENT})", target)]
    classes = {_css_unescape(val) for val in re.findall(rf"\.({_CSS_IDENT})", target)}
    if tag is None and not ids and not classes and not attr_indices:
        return False
    tag_name = _css_unescape(tag[0]).casefold() if tag is not None else None
    return ((tag_name is None or tag_name == element.tag)
            and all(value == element.attrs.get("id") for value in ids)
            and classes.issubset((element.attrs.get("class") or "").split()))


class _HTMLDocument(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.view = DocumentView()
        self.stack = [_Element("")]
        self.stylesheets: list[str] = []
        self._next_ordinal = 1
        self._closed_specimens: set[int] = set()
        self._poisoned_specimens: set[int] = set()
        self._stack_overflowed = False

    def handle_starttag(self, tag, attrs):
        ordinal = self._next_ordinal
        self._next_ordinal += 1
        node = _Element(tag, dict(attrs), ordinal=ordinal)
        self.stack[-1].children.append(node)
        for name, value in attrs:
            if value and (name in _SENSITIVE_ATTRS or name.startswith(("data-", "on"))):
                prefix = "HTML meta" if tag == "meta" else "HTML"
                label = f"{prefix} {name} attribute"
                is_url = name in _URL_ATTRS or (name.startswith("data-") and _URL_START.match(value))
                self.view.channels.append(Channel(label, value, bool(is_url)))
                if name == "style":
                    self._inspect_css(value)
                elif name == "srcdoc":
                    nested = _html_view(value)
                    self.view.channels.extend(nested.channels)
                    self.view.findings.extend(nested.findings)
                elif name == "srcset":
                    for item in value.split(","):
                        if fields := item.split():
                            self.view.channels.append(Channel(label, fields[0], True))
                elif tag == "meta" and name == "content" and (node.attrs.get("http-equiv") or "").casefold() == "refresh":
                    if match := re.search(r";\s*url\s*=\s*(.+)", value, re.I):
                        self.view.channels.append(Channel(label, match[1].strip(" \t'\""), True))
        if tag not in _VOID:
            self.stack.append(node)
            if len(self.stack) > _HTML_MAX_STACK_DEPTH:
                self._stack_overflowed = True

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == tag:
                # E3: Any end tag that pops intervening unclosed elements poisons EVERY open specimen element!
                if index < len(self.stack) - 1:
                    for open_el in self.stack[1:]:
                        if open_el.tag in _HTML_SPECIMEN_TAGS:
                            self._poisoned_specimens.add(open_el.ordinal)
                elif self.stack[index].tag in _HTML_SPECIMEN_TAGS:
                    self._closed_specimens.add(self.stack[index].ordinal)
                del self.stack[index:]
                return

    def handle_comment(self, data):
        self.view.channels.append(Channel("HTML comment", data))
        if data.strip():
            self.view.findings.append("concealed HTML comment")

    def handle_data(self, data):
        self._add_text(data)
        if self.stack[-1].tag == "style":
            self.stylesheets.append(data)
            self._inspect_css(data)

    def _add_text(self, text):
        self.stack[-1].children.append((text, self.getpos()[0]))

    def handle_entityref(self, name):
        self._add_text(html.unescape(f"&{name};"))

    def handle_charref(self, name):
        self._add_text(html.unescape(f"&#{name};"))

    def _inspect_css(self, css):
        for comment in _CSS_COMMENT.finditer(css):
            self.view.channels.append(Channel("HTML CSS comment", _css_unescape(comment[0])))
        decoded = _css_unescape(_CSS_COMMENT.sub("", css))
        self.view.channels.append(Channel("HTML CSS", decoded))
        self.view.channels.extend(Channel("HTML CSS URL", match[2], True)
                                  for match in _CSS_URL.finditer(decoded))

    def finish(self):
        rules = []
        for stylesheet in self.stylesheets:
            rules.extend(_extract_css_rules(stylesheet))

        valid_specimens = (
            frozenset()
            if self._stack_overflowed
            else (self._closed_specimens - self._poisoned_specimens)
        )

        def render(element, inherited, parent_hidden=False):
            style = inherited.copy()
            for selector, declarations in rules:
                if element.tag and _matches(element, selector):
                    style.update(declarations)
            style.update(_declarations(element.attrs.get("style") or ""))
            hidden = (element.tag in _INERT or "hidden" in element.attrs or "inert" in element.attrs
                      or (element.attrs.get("aria-hidden") or "").casefold() == "true"
                      or _hidden_style(style))
            child_style = {key: value for key, value in style.items()
                           if key in {"color", "background", "background-color", "visibility"}}
            pieces = [([(*child, None)] if isinstance(child, tuple) else
                       render(child, child_style, parent_hidden or hidden))
                      for child in element.children]
            segments = [segment for piece in pieces for segment in piece]
            text = "".join(value for value, _, _ in segments)
            concealed = hidden and (not parent_hidden or element.tag in _INERT)
            channel = (f"HTML {element.tag} content" if element.tag in _INERT else
                       "HTML hidden text" if concealed else "HTML visible text")
            if not element.tag or concealed:
                self.view.channels.append(Channel(channel, text))
                if any(isinstance(child, _Element) for child in element.children) and len(pieces) > 1:
                    self.view.channels.append(Channel(
                        channel, " ".join("".join(value for value, _, _ in piece) for piece in pieces),
                    ))
            if concealed and text.strip():
                self.view.findings.append(f"concealed {channel}")
            if hidden and not parent_hidden:
                return [("\n\n", None, None)] if element.tag in _BLOCK | _INERT else []
            if not hidden and not parent_hidden and element.ordinal in valid_specimens:
                segments = [(val, ln, element.ordinal if sp is None else sp) for val, ln, sp in segments]
            if element.tag in _BLOCK:
                return [("\n\n", None, None), *segments, ("\n\n", None, None)]
            return segments

        rendered = render(self.stack[0], {})
        self.view.lines, raw_spans = _visible_lines_with_spans(rendered)
        raw_text = "\n".join(line.text for line in self.view.lines)
        lead_trim = len(raw_text) - len(raw_text.lstrip())
        self.view.text = raw_text.strip()
        text_len = len(self.view.text)
        self.view.html_specimen_spans = [
            (max(0, s - lead_trim), min(text_len, e - lead_trim))
            for s, e in raw_spans
            if e - lead_trim > max(0, s - lead_trim) and s - lead_trim < text_len
        ]
        return self.view


def _visible_lines(segments):
    lines, _ = _visible_lines_with_spans([(t, s, None) for t, s in segments])
    return lines


def _visible_lines_with_spans(segments):
    lines = []
    pieces = []
    numbers = []
    spans_by_ord: dict[int, list[int]] = {}
    cursor = 0
    for text, start, spec_ord in segments:
        # P1 #1: Normalize all 7 line separators (CRLF, CR, LS, PS, NEL -> LF) BEFORE computing spans
        # so HTML specimen offsets match canonical LineMap coordinates with zero CRLF/&#13; drift.
        canon_text = canonical_line_map(text).text
        for offset, part in enumerate(canon_text.split("\n")):
            if offset:
                lines.append(VisibleLine("".join(pieces), min(numbers, default=0),
                                         max(numbers, default=0)))
                pieces.clear()
                numbers.clear()
                cursor += 1
            if part:
                seg_start = cursor
                pieces.append(part)
                cursor += len(part)
                if spec_ord is not None:
                    bounds = spans_by_ord.get(spec_ord)
                    if bounds is None:
                        spans_by_ord[spec_ord] = [seg_start, cursor]
                    else:
                        bounds[1] = cursor
                if start is not None and part.strip():
                    numbers.append(start + offset)
    if pieces:
        lines.append(VisibleLine("".join(pieces), min(numbers, default=0),
                                 max(numbers, default=0)))
    spans = sorted((b[0], b[1]) for b in spans_by_ord.values() if b[1] > b[0])
    return lines, spans


def _html_view(text: str) -> DocumentView:
    parser = _HTMLDocument()
    try:
        parser.feed(text)
        if parser.cdata_elem and parser.rawdata:
            parser.handle_data(parser.rawdata)
            parser.rawdata = ""
        elif parser.rawdata.startswith("<!--"):
            parser.handle_comment(parser.rawdata[4:])
            parser.rawdata = ""
        parser.close()
        view = parser.finish()
        view.rendered_from_html = True
        return view
    except Exception as error:
        raise ValueError("Malformed HTML source") from error


def _json_channels(value, findings):
    if isinstance(value, dict):
        role = value.get("role")
        if (isinstance(role, str) and role.strip().casefold() in {"system", "developer"}
                and any(value.get(name) for name in ("content", "instructions"))):
            findings.append("fake authority in JSON message role")
        for key, item in value.items():
            yield Channel("JSON key", key)
            yield from _json_channels(item, findings)
    elif isinstance(value, list):
        for item in value:
            yield from _json_channels(item, findings)
    elif isinstance(value, str):
        yield Channel("JSON string", value)


def _mail_view(raw: bytes) -> DocumentView:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    if not message.keys():
        raise ValueError("Email source lacks headers")
    view = DocumentView()

    def visit(part, *, in_attachment: bool = False):
        body = []
        headers = part.items()
        if part.defects or any(getattr(header, "defects", ()) for _, header in headers):
            view.anomalies.append("corpus_invalid_mime: Malformed MIME structure or header")
        view.channels.extend(Channel("email header", f"{name}: {value}") for name, value in headers)
        for label, value in (("MIME preamble", part.preamble), ("MIME epilogue", part.epilogue)):
            if value:
                view.channels.append(Channel(label, value))
        encoding = (part.get("Content-Transfer-Encoding") or "").strip().casefold()
        is_attach = in_attachment or part.get_content_disposition() == "attachment"
        if part.is_multipart():
            if encoding not in _IDENTITY_ENCODINGS:
                view.anomalies.append("corpus_invalid_mime: Unexpected multipart transfer encoding")
            for child in part.iter_parts():
                body.extend(visit(child, in_attachment=is_attach))
        else:
            decoded = part.get_payload(decode=True)
            if (part.defects or decoded is None
                    or encoding not in _IDENTITY_ENCODINGS | {"base64", "quoted-printable"}):
                view.anomalies.append("corpus_invalid_mime: Malformed MIME transfer encoding")
            else:
                filename = part.get_filename() or ""
                if filename:
                    view.channels.append(Channel("MIME attachment filename", filename))
                content_type = part.get_content_type()
                extension = {
                    "text/html": ".html", "text/csv": ".csv", "application/json": ".json",
                    "application/xml": ".xml", "text/xml": ".xml", "message/rfc822": ".eml",
                    "text/calendar": ".ics", "application/ics": ".ics",
                }.get(content_type, Path(filename).suffix.casefold() or ".txt")
                try:
                    text = decoded.decode(part.get_content_charset() or "utf-8-sig")
                    if extension != ".eml" and re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
                        raise ValueError("Binary attachment")
                    nested = document_view(extension, decoded, text)
                except (LookupError, ValueError, csv.Error, ElementTree.ParseError):
                    view.anomalies.append("corpus_uninspectable_mime: MIME part cannot be inspected as text")
                else:
                    is_inline_display = (
                        content_type in {"text/plain", "text/html"} and not filename
                        and not is_attach
                    )
                    if is_inline_display:
                        view.mime_leaves.append(MimeLeaf(
                            content_type=content_type,
                            text=nested.text,
                            html_specimen_spans=list(nested.html_specimen_spans),
                            inline_display=True,
                        ))
                        body.append(nested.text)
                    else:
                        view.channels.append(Channel("decoded MIME part", text))
                    view.channels.extend(
                        ch for ch in nested.channels
                        if not (is_inline_display and ch.name == "HTML visible text")
                    )
                    view.findings.extend(nested.findings)
                    view.anomalies.extend(nested.anomalies)
                    if extension in {".json", ".jsonl", ".ndjson", ".csv", ".tsv", ".ics"}:
                        view.anomalies.extend(inspect_data_integrity("attachment", text.encode("utf-8"),
                                                                    f"part{extension}").anomalies)
        view.findings.extend(inspect_mail_headers(headers, "\n".join(body)))
        return body if not is_attach else []

    view.text = "\n".join(visit(message))
    return view


def document_view(extension: str, raw: bytes, text: str) -> DocumentView:
    check_not_binary(raw, f"source{extension}" if extension else "")
    if extension in {".html", ".htm"}:
        return _html_view(text)
    if extension == ".eml":
        return _mail_view(raw)
    if extension in {".json", ".jsonl", ".ndjson"}:
        findings: list[str] = []
        anomalies: list[str] = []
        duplicates = []
        records = [text] if extension == ".json" else [line for line in text.splitlines() if line.strip()]
        data = [parse_corpus_json(record, anomalies, duplicates) for record in records]
        channels = list(_json_channels(data + duplicates, findings))
        channels.append(Channel("decoded JSON", json.dumps(data + duplicates, ensure_ascii=False)))
        return DocumentView(text, channels, findings, anomalies)
    if extension == ".ics":
        unfolded = re.sub(r"\r?\n[ \t]", "", text)
        channels = []
        visible_parts = []
        for line in unfolded.splitlines():
            if ":" in line:
                prop, _, val = line.partition(":")
                name = prop.split(";", 1)[0].strip().upper()
                if name in {"SUMMARY", "DESCRIPTION", "LOCATION", "ORGANIZER", "ATTENDEE", "URL"}:
                    channels.append(Channel(f"ICS {name}", val, name == "URL"))
                if name in {"SUMMARY", "DESCRIPTION"} and val.strip():
                    visible_parts.append(val.strip().replace("\\n", " ").replace("\\,", ","))
        return DocumentView("\n".join(visible_parts), channels)
    if extension in {".csv", ".tsv"}:
        ensure_bounded_csv_limit()
        delimiter = "\t" if extension == ".tsv" else ","
        rows = csv.reader(io.StringIO(text, newline=""), strict=True, delimiter=delimiter)
        channels = []
        for row in rows:
            channels.extend(Channel("CSV cell", cell) for cell in row)
            channels.append(Channel("CSV row", " ".join(row)))
        return DocumentView(text, channels)
    if extension in {".rss", ".atom"}:
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
            raise ValueError("Feed XML document type and entity declarations are disallowed")
        root = ElementTree.fromstring(text)
        view = DocumentView()
        view.channels.extend(
            Channel("XML markup", comment or instruction)
            for comment, instruction in re.findall(r"<!--(.*?)-->|<\?(.*?)\?>", text, re.S)
        )
        parts: list[str] = []

        def _local(tag: str) -> str:
            return tag.rsplit("}", 1)[-1].lower()

        entries = [node for node in root.iter() if _local(node.tag) in {"item", "entry"}]
        for entry in entries:
            title = date_str = link_val = ""
            body_chunks: list[str] = []
            for child in entry:
                cname = _local(child.tag)
                ctext = "".join(child.itertext()).strip()
                if cname == "title" and ctext:
                    title = ctext
                elif cname in {"pubdate", "published", "updated"} and ctext and not date_str:
                    date_str = ctext
                elif cname == "link":
                    href = child.attrib.get("href", "").strip() or ctext
                    if href:
                        link_val = href
                        view.channels.append(Channel("feed link", href, True))
                elif cname in {"description", "summary", "content", "encoded"} and ctext:
                    if "<" in ctext and ">" in ctext:
                        html_sub = _html_view(ctext)
                        view.channels.extend(html_sub.channels)
                        view.findings.extend(html_sub.findings)
                        view.anomalies.extend(html_sub.anomalies)
                        if html_sub.text.strip():
                            body_chunks.append(html_sub.text.strip())
                    else:
                        body_chunks.append(ctext)
            header = " ".join(x for x in (title, f"({date_str})" if date_str else "") if x)
            if header:
                parts.append(header)
                view.channels.append(Channel("feed header", header))
            for chunk in body_chunks:
                parts.append(chunk)
                view.channels.append(Channel("feed body", chunk))
            if link_val and not body_chunks and not title:
                parts.append(link_val)
        view.text = "\n".join(parts)
        return view
    if extension == ".xml":
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
            raise ValueError("XML document type and entity declarations are disallowed")
        root = ElementTree.fromstring(text)
        channels = [Channel("XML markup", comment or instruction) for comment, instruction in
                    re.findall(r"<!--(.*?)-->|<\?(.*?)\?>", text, re.S)]
        for node in root.iter():
            channels.extend(Channel("XML attribute", value, key.rsplit("}", 1)[-1] in _URL_ATTRS)
                            for key, value in node.attrib.items())
        channels.append(Channel("XML text", "".join(root.itertext())))
        return DocumentView(" ".join(root.itertext()), channels)
    if extension == ".md":
        view = _html_view(text) if _markdown_has_real_html(text) else DocumentView(
            text, lines=_visible_lines([(text, 1)]),
        )
        view.channels.extend(Channel("Markdown link", match[1], True)
                             for match in _MARKDOWN_URL.finditer(text))
        return view
    normalized = text.replace("\x0c", " ") if extension == ".txt" else text
    channels = _html_view(normalized).channels if _markdown_has_real_html(normalized) else []
    return DocumentView(normalized, channels, lines=_visible_lines([(normalized, 1)]))
