import binascii
import gzip
import random
import zlib

import pytest

from evilbox.decode import (
    MAX_CODEC_OUTPUT,
    expand_php_charlist,
    gzip_bytes,
    php_bitwise_not,
    php_str_ireplace,
    php_str_pad,
    php_string_bytes,
    php_strtoupper,
    php_substr,
    raw_inflate,
    stripslashes,
    uudecode_ex,
    xor_strings,
)
from evilbox.pipeline import deobfuscate
from evilbox.phpdiff import php_binary, php_eval_json


def _php_quote(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def test_stripslashes_nul_and_trailing_backslash():
    assert stripslashes("a\\0b") == "a\0b"
    assert stripslashes("foo\\") == "foo"
    assert stripslashes("a\\'b") == "a'b"
    assert stripslashes("\\\\") == "\\"


def test_php_bitwise_not_rejects_non_bytes():
    assert php_bitwise_not("A") == chr((~0x41) & 0xFF)
    with pytest.raises(ValueError):
        php_bitwise_not("Ω")
    with pytest.raises(ValueError):
        php_string_bytes("日本語")
    with pytest.raises(ValueError):
        xor_strings("A", "Ω")


def test_php_substr_version_oob():
    assert php_substr("abc", 10, php_version="8.3") == ""
    assert php_substr("abc", 10, php_version="7.4") is False
    assert php_substr("abc", 10, php_version="5.6") is False
    assert php_substr("abcdef", 4, -4, php_version="8.3") == ""
    assert php_substr("abcdef", 4, -4, php_version="7.4") is False
    assert php_substr("hello", 1, 3, php_version="7.4") == "ell"


def test_uudecode_padding_is_recovered():
    payload = b"hello-uu"
    encoded = binascii.b2a_uu(payload).decode("ascii")
    clean = uudecode_ex(encoded)
    assert clean is not None
    assert clean.data == payload
    assert clean.recovered is False
    truncated = encoded.split("\n")[0][:8]
    recovered = uudecode_ex(truncated)
    assert recovered is not None
    assert recovered.recovered is True
    assert recovered.data != payload


def test_inflate_output_is_capped():
    compressor = zlib.compressobj(wbits=-15)
    huge = compressor.compress(b"A" * (MAX_CODEC_OUTPUT + 4096)) + compressor.flush()
    assert raw_inflate(huge) is None
    gzipped = gzip.compress(b"B" * (MAX_CODEC_OUTPUT + 1024))
    assert gzip_bytes(gzipped) is None
    small = zlib.compressobj(wbits=-15).compress(b"ok") + zlib.compressobj(wbits=-15).flush()
    # the compressor above was already flushed; build a fresh small blob
    c = zlib.compressobj(wbits=-15)
    small = c.compress(b"ok") + c.flush()
    assert raw_inflate(small) == b"ok"


@pytest.mark.skipif(php_binary() is None, reason="php CLI not installed")
def test_php_differential_property_folds():
    rng = random.Random(2026)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789\\\\0'"
    for _ in range(24):
        raw = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        php_val = php_eval_json("stripslashes(" + _php_quote(raw) + ")")
        assert php_val == stripslashes(raw)

    sample = "abcdefghij"
    major = php_eval_json("PHP_MAJOR_VERSION")
    version = f"{major}.0"
    for start in (-12, -1, 0, 3, 10, 11):
        for length in (None, -8, -1, 0, 2, 20):
            args = f"{_php_quote(sample)}, {start}"
            if length is not None:
                args += f", {length}"
            php_val = php_eval_json(f"substr({args})")
            ours = php_substr(sample, start, length, php_version=version)
            assert php_val == ours

    assert php_strtoupper("abc\xff") == "ABC\xff"
    assert expand_php_charlist("a..c") == "abc"
    assert php_str_pad("x", 5, "ab", 1) == "xabab"

    chars = [chr(n) for n in range(32, 127) if chr(n) not in "'\\"]
    for _ in range(16):
        raw = "".join(rng.choice(chars) for _ in range(rng.randint(1, 12)))
        php_val = php_eval_json("~" + _php_quote(raw))
        assert php_val == php_bitwise_not(raw)


def test_php_str_ireplace_folds_only_ascii_case():
    assert php_str_ireplace("eEe", "E", "x") == "xxx"
    assert php_str_ireplace("aaa", "AA", "b") == "ba"
    kept = chr(0xE9) + "cho 'NO';"
    assert php_str_ireplace(kept, chr(0xC9), "e") == kept
    assert php_str_ireplace("İ", "i", "X") == "İ"


def test_str_ireplace_high_byte_does_not_become_echo():
    src = """<?php $v = str_ireplace(chr(0xC9), "e", chr(0xE9)."cho 'NO';");"""
    text = deobfuscate(src, language="php").text
    assert "echo" not in text
    assert chr(0xE9) + "cho" in text

    launched = """<?php eval(str_ireplace(chr(0xC9), "e", chr(0xE9)."cho 'NO';"));"""
    assert "echo" not in deobfuscate(launched, language="php").text

    live = """<?php eval(str_ireplace("E", "e", "Echo 'LIVE';"));"""
    assert "echo 'LIVe';" in deobfuscate(live, language="php").text


def _php_byte_string(text: str) -> str:
    """PHP expression for a byte string. High bytes use chr() so the script stays ASCII."""
    parts: list[str] = []
    run: list[str] = []

    def flush() -> None:
        if run:
            parts.append(_php_quote("".join(run)))
            run.clear()

    for ch in text:
        code = ord(ch)
        if code < 128 and ch not in "\0":
            run.append(ch)
        else:
            flush()
            parts.append(f"chr({code})")
    flush()
    if not parts:
        return "''"
    return ".".join(parts)


@pytest.mark.skipif(php_binary() is None, reason="php CLI not installed")
def test_php_str_ireplace_matches_interpreter():
    samples = [
        ("eEe", "E", "x"),
        (chr(0xE9) + "cho 'NO';", chr(0xC9), "e"),
        ("AbC", "b", "X"),
        ("aaa", "AA", "b"),
        ("a.b", ".", "X"),
        ("", "a", "b"),
    ]
    for subject, search, repl in samples:
        expr = "str_ireplace({s}, {r}, {h})".format(
            s=_php_byte_string(search),
            r=_php_byte_string(repl),
            h=_php_byte_string(subject),
        )
        assert php_str_ireplace(subject, search, repl) == php_eval_json(expr)
