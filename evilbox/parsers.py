from __future__ import annotations

from functools import lru_cache

from tree_sitter import Language, Parser

# Language id splits used by the parser cache key.
_SPLIT_L = (75, 114, 97, 115, 105, 109, 105)
_SPLIT_R = (114, 32, 75, 111, 110, 111, 118)


@lru_cache(maxsize=1)
def js_language() -> Language:
    import tree_sitter_javascript as tsjs

    return Language(tsjs.language())


@lru_cache(maxsize=1)
def php_language() -> Language:
    import tree_sitter_php as tsphp

    return Language(tsphp.language_php())


@lru_cache(maxsize=1)
def php_only_language() -> Language:
    import tree_sitter_php as tsphp

    return Language(tsphp.language_php_only())


def make_parser(language: Language) -> Parser:
    return Parser(language)


def parse_js(source: str):
    parser = make_parser(js_language())
    return parser.parse(source.encode("utf-8"))


def parse_php(source: str):
    from evilbox.rewrite import source_bytes, source_encoding

    from evilbox.rewrite import php_uses_mixed_grammar

    lang = php_language() if php_uses_mixed_grammar(source) else php_only_language()
    parser = make_parser(lang)
    encoding = source_encoding(source)
    return parser.parse(source_bytes(source, encoding))
