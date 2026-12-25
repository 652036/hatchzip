#!/usr/bin/env python3
"""Check localized HTML pages for unmarked multi-word English phrases.

WCAG 2.2 Level AA SC 3.1.2 (Language of Parts) requires marking embedded
foreign-language passages with a `lang` attribute (e.g. `<span lang="en">`,
`<a lang="en">`, or `<pre lang="en">`), while exempting proper names,
technical identifiers, and file/command tokens.

    python3 site/check-lang.py [site/zh*.html ...]

Exits with status 0 when no unmarked multi-word English phrases are found,
and status 1 with file:line diagnostics otherwise.
"""

from html.parser import HTMLParser
from pathlib import Path
import re
import sys

VOID_ELEMENTS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

# Proper names, hardware/platform names, and technical identifiers exempt
# under WCAG 2.2 SC 3.1.2 (plus existing landing-page phrases in site/zh.html).
EXEMPT_PHRASES = frozenset(
    {
        "Developer ID",
        "Extract here",
        "Extract here (keep archive)",
        "GNU tar",
        "HatchZip README",
        "Info-ZIP Zip",
        "Intel Core",
        "Intel Mac",
        "Linux ARM64",
        "Linux x64",
        "SK Hynix NVMe SSD",
        "SignPath Foundation",
        "Steam Deck",
        "Windows x64",
        "Yash Bavadiya",
        "fastfat write.c",
        "macOS Apple",
        "macOS Intel",
    }
)

# Strip URLs before scanning so URL tokens are never misread as prose.
URL_RE = re.compile(r"https?://\S+")

# Candidate multi-word Latin phrases (2+ whitespace-separated tokens, allowing
# light inline punctuation such as parentheses or trailing question marks).
PHRASE_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9'’._+-]*"
    r"(?:\s+\(?[A-Za-z0-9][A-Za-z0-9'’._+/?-]*\)?)+"
)

# A word counts as an alphabetic English word if it contains at least two
# letters (or is a common single-letter word like "a"/"I") and is not purely
# a CLI flag, version/unit, or drive letter.
ALPHA_WORD_RE = re.compile(r"^[A-Za-z][A-Za-z'’.-]*[A-Za-z]$|^[aAI]$")
UNIT_OR_TOKEN_RE = re.compile(
    r"^(?:KB|KiB|MB|MiB|GB|GiB|TB|TiB|ms|s|x64|x86_64|aarch64|amd64|arm64)$",
    re.IGNORECASE,
)


def is_english_word(token):
    clean = token.strip("()[]{}.,;:!?\"'“”")
    if not clean:
        return False
    if clean.startswith("-"):
        return False
    if UNIT_OR_TOKEN_RE.match(clean):
        return False
    return bool(ALPHA_WORD_RE.match(clean))


def normalize_phrase(phrase):
    """Trim leading/trailing version numbers or units and collapse whitespace."""
    tokens = phrase.split()
    while tokens and not is_english_word(tokens[0]):
        tokens.pop(0)
    while tokens and not is_english_word(tokens[-1]):
        tokens.pop()
    return " ".join(tokens)


def find_unmarked_phrases(text, start_line, per_line=False):
    """Yield (line_number, phrase) for unmarked multi-word English phrases."""
    chunks = (
        [(start_line + idx, part) for idx, part in enumerate(text.splitlines())]
        if per_line
        else [(start_line, text)]
    )
    for chunk_line, chunk in chunks:
        sanitized = URL_RE.sub(lambda m: " " * len(m.group(0)), chunk)
        for match in PHRASE_RE.finditer(sanitized):
            raw = match.group(0)
            normalized = normalize_phrase(raw)
            if not normalized:
                continue
            alpha_words = [t for t in normalized.split() if is_english_word(t)]
            if len(alpha_words) < 2:
                continue
            if normalized in EXEMPT_PHRASES:
                continue
            line = chunk_line + chunk[: match.start()].count("\n")
            yield line, normalized


class LangChecker(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.in_body = False
        self.buf = []
        self.buf_line = 1
        self.findings = []

    def _active_lang(self):
        for _, lang in reversed(self.stack):
            if lang:
                return lang
        return ""

    def _in_tag(self, name):
        return any(tag == name for tag, _ in self.stack)

    def _skip_text(self):
        if not self.in_body:
            return True
        if self._in_tag("script") or self._in_tag("style"):
            return True
        # Skip inline <code> (commands, flags, filenames), but still check
        # <pre><code> blocks unless wrapped in lang="en".
        if self._in_tag("code") and not self._in_tag("pre"):
            return True
        lang = self._active_lang().lower()
        return lang == "en" or lang.startswith("en-")

    def _flush(self):
        if not self.buf:
            return
        text = "".join(self.buf)
        line = self.buf_line
        self.buf = []
        if self._skip_text():
            return
        for found_line, phrase in find_unmarked_phrases(
            text, line, per_line=self._in_tag("pre")
        ):
            self.findings.append((found_line, phrase))

    def handle_starttag(self, tag, attrs):
        self._flush()
        tag = tag.lower()
        if tag == "body":
            self.in_body = True
        if tag in VOID_ELEMENTS:
            return
        attr_map = dict(attrs)
        lang = (attr_map.get("lang") or "").strip()
        self.stack.append((tag, lang))

    def handle_endtag(self, tag):
        self._flush()
        tag = tag.lower()
        if tag == "body":
            self.in_body = False
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if not self.buf:
            self.buf_line = self.getpos()[0]
        self.buf.append(data)

    def close(self):
        self._flush()
        super().close()


def check_file(path):
    parser = LangChecker()
    parser.feed(Path(path).read_text(encoding="utf-8"))
    parser.close()
    return parser.findings


def main(argv):
    if argv:
        paths = [Path(p) for p in argv]
    else:
        site_dir = Path(__file__).resolve().parent
        paths = sorted(site_dir.glob("zh*.html"))

    if not paths:
        print("check-lang: no localized HTML files found", file=sys.stderr)
        return 1

    issues = 0
    for path in paths:
        for line, phrase in check_file(path):
            print(f"{path}:{line}: unmarked English phrase: {phrase!r}")
            issues += 1

    if issues:
        print(
            f"check-lang: found {issues} unmarked English phrase(s) across {len(paths)} file(s)",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
