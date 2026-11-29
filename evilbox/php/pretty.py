from __future__ import annotations

from evilbox.rewrite import php_open_tag_length


def pretty_php(source: str) -> str:
    """Indent PHP using brace/semicolon rules, leaving string and comment contents alone."""
    chars: list[str] = []
    protect: list[bool] = []
    i = 0
    indent = 0
    bol = True
    in_squote = False
    in_dquote = False
    in_backtick = False
    in_line_comment = False
    in_block_comment = False
    heredoc_end: str | None = None
    in_php = not (source.lstrip().startswith("<?") or "<?" in source[:200])

    def emit(text: str, literal: bool = False) -> None:
        chars.extend(text)
        protect.extend([literal] * len(text))

    def ends_with_nl() -> bool:
        return bool(chars) and chars[-1] == "\n"

    def write_indent() -> None:
        nonlocal bol
        if bol:
            emit("    " * max(indent, 0))
            bol = False

    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""

        if heredoc_end:
            emit(ch, True)
            if ch == "\n":
                bol = True
                line_end = source.find("\n", i + 1)
                line = source[i + 1 :] if line_end == -1 else source[i + 1 : line_end]
                if line.strip() == heredoc_end or line.strip() == heredoc_end + ";":
                    heredoc_end = None
            i += 1
            continue

        if in_line_comment:
            emit(ch, True)
            if ch == "\n":
                in_line_comment = False
                bol = True
            i += 1
            continue

        if in_block_comment:
            emit(ch, True)
            if ch == "*" and nxt == "/":
                emit("/", True)
                i += 2
                in_block_comment = False
                continue
            if ch == "\n":
                bol = True
            i += 1
            continue

        if in_squote:
            emit(ch, True)
            if ch == "\\" and nxt:
                emit(nxt, True)
                i += 2
                continue
            if ch == "'":
                in_squote = False
            i += 1
            continue

        if in_dquote:
            emit(ch, True)
            if ch == "\\" and nxt:
                emit(nxt, True)
                i += 2
                continue
            if ch == '"':
                in_dquote = False
            i += 1
            continue

        if in_backtick:
            emit(ch, True)
            if ch == "\\" and nxt:
                emit(nxt, True)
                i += 2
                continue
            if ch == "`":
                in_backtick = False
            i += 1
            continue

        if not in_php:
            tag = php_open_tag_length(source, i)
            if tag is not None:
                emit(source[i : i + tag])
                i += tag
                in_php = True
                bol = False
                continue
            emit(ch, True)
            bol = ch == "\n"
            i += 1
            continue

        if source.startswith("?>", i):
            emit("?>")
            i += 2
            in_php = False
            bol = False
            continue

        if ch == "/" and nxt == "/":
            write_indent()
            emit("//", True)
            i += 2
            in_line_comment = True
            continue
        if ch == "#" and not in_dquote:
            write_indent()
            emit("#", True)
            i += 1
            in_line_comment = True
            continue
        if ch == "/" and nxt == "*":
            write_indent()
            emit("/*", True)
            i += 2
            in_block_comment = True
            continue
        if source.startswith("<<<", i):
            write_indent()
            j = i + 3
            quote = ""
            if j < len(source) and source[j] in "'\"":
                quote = source[j]
                j += 1
            k = j
            while k < len(source) and (source[k].isalnum() or source[k] == "_"):
                k += 1
            heredoc_end = source[j:k]
            emit(source[i:k])
            i = k
            if quote and i < len(source) and source[i] == quote:
                emit(source[i])
                i += 1
            continue

        if ch in " \t" and bol:
            i += 1
            continue

        if ch == "\n":
            if chars and not ends_with_nl():
                emit("\n")
            bol = True
            i += 1
            continue

        if ch == "{":
            write_indent()
            emit("{")
            emit("\n")
            indent += 1
            bol = True
            i += 1
            continue

        if ch == "}":
            indent -= 1
            if not bol and chars and not ends_with_nl():
                emit("\n")
            bol = True
            write_indent()
            emit("}")
            i += 1
            if i < len(source) and source[i] == ";":
                emit(";")
                i += 1
            emit("\n")
            bol = True
            continue

        if ch == ";":
            write_indent()
            emit(";")
            emit("\n")
            bol = True
            i += 1
            continue

        if ch == "'":
            write_indent()
            emit(ch, True)
            in_squote = True
            i += 1
            continue
        if ch == '"':
            write_indent()
            emit(ch, True)
            in_dquote = True
            i += 1
            continue
        if ch == "`":
            write_indent()
            emit(ch, True)
            in_backtick = True
            i += 1
            continue

        write_indent()
        emit(ch)
        i += 1

    return _finish(chars, protect)


def _finish(chars: list[str], protect: list[bool]) -> str:
    """Trim code lines only. Spaces and blank lines inside literals stay."""
    lines: list[tuple[str, bool]] = []
    buf: list[str] = []
    literal = False
    for ch, flag in zip(chars, protect):
        if ch == "\n":
            lines.append(("".join(buf), literal or flag))
            buf = []
            literal = False
            continue
        buf.append(ch)
        literal = literal or flag
    if buf:
        lines.append(("".join(buf), literal))

    cleaned: list[tuple[str, bool]] = []
    for content, flag in lines:
        if not flag:
            content = content.rstrip()
        if content == "" and not flag and cleaned and cleaned[-1] == ("", False):
            continue
        cleaned.append((content, flag))

    body = "\n".join(content for content, _flag in cleaned)
    if cleaned and not cleaned[0][1]:
        body = body.lstrip()
    if cleaned and not cleaned[-1][1]:
        body = body.rstrip()
    return body + "\n"
