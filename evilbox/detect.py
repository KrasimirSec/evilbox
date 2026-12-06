from __future__ import annotations

import re
from pathlib import Path

JS_EXTS = {".js", ".mjs", ".cjs"}
PHP_EXTS = {".php", ".phtml", ".php5", ".php7", ".phps"}

# `<?php` is case-insensitive and stops before the next identifier character
# (`<?phpecho` is not a tag). `<?=` is always a tag. A short tag is `<?`
# plus whitespace or `@`.
_PHP_TAG_RE = re.compile(r"<\?(?:php(?![\w])|=|[\s@])", re.IGNORECASE)
# `<?eval` / `<?echo` / `<?system` at the start of a line. Not `<?xml`.
_SHORT_GLUED_RE = re.compile(
    r"(?:^|\n)[ \t]*<\?(?!php)(?!xml\b)[A-Za-z_]",
    re.IGNORECASE,
)


def _has_php_open_tag(source: str) -> bool:
    window = source[:400]
    return _PHP_TAG_RE.search(window) is not None or _SHORT_GLUED_RE.search(window) is not None


def detect_language(source: str, path: str | None = None, lang: str = "auto") -> str:
    if lang in {"js", "php"}:
        return lang
    if path and path not in {"-", ""}:
        ext = Path(path).suffix.lower()
        if ext in JS_EXTS:
            return "js"
        if ext in PHP_EXTS:
            return "php"
    if _has_php_open_tag(source):
        return "php"
    sample = source[:800]
    if "$" in sample and ("function " in sample or "->" in sample or "=>" in sample):
        if "var " not in sample and "const " not in sample and "let " not in sample:
            return "php"
    return "js"
