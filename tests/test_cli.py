import io
import sys

from evilbox.cli import main
from evilbox.sandbox import SandboxError


def _stdin_bytes(monkeypatch, data: bytes) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data), encoding="utf-8"))


def test_cli_stdin_php_keeps_raw_bytes(monkeypatch, capsys):
    """Piped PHP must keep latin-1 bytes, matching a .php file read.

    UTF-8 stdin turned C3 A9 into U+00E9, so `ord` became 233 instead of 195
    and a later `eval` spliced a different command than the interpreter runs.
    A lone 0xFF byte aborted the decode with UnicodeDecodeError.
    """
    sample = b'<?php $s = "' + bytes([0xC3, 0xA9]) + b'"; echo ord($s); echo "|"; echo strlen($s);'
    _stdin_bytes(monkeypatch, sample)
    assert main(["-", "--lang", "php"]) == 0
    out = capsys.readouterr().out
    assert "echo 195;" in out
    assert "echo 233;" not in out
    assert "strlen($s)" in out

    _stdin_bytes(monkeypatch, sample)
    assert main(["-"]) == 0
    auto = capsys.readouterr().out
    assert "echo 195;" in auto
    assert "echo 233;" not in auto

    raw_ff = b'<?php echo ord("' + bytes([0xFF]) + b'");'
    _stdin_bytes(monkeypatch, raw_ff)
    assert main(["-", "--lang", "php"]) == 0
    assert "echo 255;" in capsys.readouterr().out


def test_cli_stdin_js_utf8(monkeypatch, capsys):
    _stdin_bytes(monkeypatch, 'var x = "a" + "b";\n'.encode("utf-8"))
    assert main(["-", "--lang", "js"]) == 0
    assert "ab" in capsys.readouterr().out


def test_cli_js_stdout(tmp_path, capsys):
    src = tmp_path / "packed.js"
    src.write_text('var x = "a" + "b";\n', encoding="utf-8")
    assert main([str(src), "--lang", "js"]) == 0
    out = capsys.readouterr().out
    assert "ab" in out


def test_cli_output_file(tmp_path):
    src = tmp_path / "packed.php"
    src.write_text("<?php echo 1+2;", encoding="utf-8")
    dest = tmp_path / "clean.php"
    assert main([str(src), "-o", str(dest), "--lang", "php"]) == 0
    assert "3" in dest.read_text(encoding="utf-8")


def test_cli_report_json(tmp_path, capsys):
    src = tmp_path / "packed.php"
    src.write_text("<?php eval($_POST['x']);", encoding="utf-8")
    dest = tmp_path / "clean.php"
    report = tmp_path / "rep.json"
    assert main([str(src), "-o", str(dest), "--report", str(report), "--lang", "php"]) == 0
    data = report.read_text(encoding="utf-8")
    assert "evilbox.report.v1" in data
    assert "webshell" in data
    assert "surface_signatures" in data
    assert "correlation" in data
    assert "campaign_keys" in data
    assert "T1505.003" in data
    err = capsys.readouterr().err
    assert "roles:" in err
    assert "surface signatures" in err


def test_cli_batch(tmp_path):
    folder = tmp_path / "samples"
    folder.mkdir()
    (folder / "a.js").write_text('var x = "a" + "b";\n', encoding="utf-8")
    (folder / "b.php").write_text("<?php echo 1+2;", encoding="utf-8")
    out = tmp_path / "out"
    assert main([str(folder), "-o", str(out)]) == 0
    assert (out / "a.clean.js").is_file()
    assert (out / "b.clean.php").is_file()
    assert (out / "a.report.json").is_file()
    assert (out / "clusters.json").is_file()


def test_cli_sandbox_js_uses_browser_lab(tmp_path, monkeypatch, capsys):
    seen: dict = {}

    def fake_run(sample, **kwargs):
        seen["sample"] = sample
        seen.update(kwargs)
        raise SandboxError("stop-js")

    monkeypatch.setattr("evilbox.cli.run_js_sandbox", fake_run)
    src = tmp_path / "x.js"
    src.write_text('var a = ["en"]; var b = ["op"]; var x = b[0] + a[0];\n', encoding="utf-8")
    assert main([str(src), "--sandbox", "observe", "--sandbox-host", "checkout.shop.test"]) == 2
    assert seen.get("mode") == "observe"
    assert seen.get("host") == "checkout.shop.test"
    assert seen.get("timeout") >= 20
    assert "stop-js" in capsys.readouterr().err


def test_interactive_menu_static(tmp_path, monkeypatch, capsys):
    src = tmp_path / "a.js"
    src.write_text('var x = "a" + "b";\n', encoding="utf-8")
    dest = tmp_path / "out.js"
    replies = iter(["1", str(src), str(dest), "", "js"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(replies))
    assert main([]) == 0
    assert "ab" in dest.read_text(encoding="utf-8")


def test_interactive_quit(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _prompt="": "6")
    assert main([]) == 0


def test_interactive_web_menu(monkeypatch):
    calls = []

    def capture(argv):
        calls.append(argv)
        return 0

    replies = iter(["5", "127.0.0.1", "8765", "n"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(replies))
    from evilbox.interactive import run_interactive

    assert run_interactive(capture) == 0
    assert calls == [["serve", "--host", "127.0.0.1", "--port", "8765"]]


def test_cli_help_mentions_serve(capsys):
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    else:
        raise AssertionError("expected --help to exit")
    out = capsys.readouterr().out
    assert "evilbox serve" in out
    try:
        main(["serve", "--help"])
    except SystemExit as exc:
        assert exc.code == 0
    else:
        raise AssertionError("expected --help to exit")
    out = capsys.readouterr().out
    assert "web UI" in out or "web" in out.lower()
    assert "sandbox is not exposed" in out


def test_cli_sandbox_observe_defaults_to_php83(tmp_path, monkeypatch, capsys):
    seen: dict = {}

    def fake_run(sample, **kwargs):
        seen.update(kwargs)
        raise SandboxError("stop-after-version")

    monkeypatch.setattr("evilbox.cli.run_php_sandbox", fake_run)
    src = tmp_path / "sample.php"
    src.write_text("<?php echo 1;", encoding="utf-8")
    assert main([str(src), "--sandbox", "observe"]) == 2
    assert seen.get("php_version") == "8.3"
    assert "stop-after-version" in capsys.readouterr().err


def test_cli_sandbox_php_version_74_is_opt_in(tmp_path, monkeypatch, capsys):
    seen: dict = {}

    def fake_run(sample, **kwargs):
        seen.update(kwargs)
        raise SandboxError("stop-after-version")

    monkeypatch.setattr("evilbox.cli.run_php_sandbox", fake_run)
    src = tmp_path / "sample.php"
    src.write_text("<?php echo 1;", encoding="utf-8")
    assert main([str(src), "--sandbox", "observe", "--php-version", "7.4"]) == 2
    assert seen.get("php_version") == "7.4"
    assert "stop-after-version" in capsys.readouterr().err


def test_cli_sandbox_docker_missing(tmp_path, monkeypatch, capsys):
    src = tmp_path / "sample.php"
    src.write_text("<?php echo 1;", encoding="utf-8")
    monkeypatch.setattr("evilbox.sandbox.shutil.which", lambda _: None)
    assert main([str(src), "--sandbox", "observe"]) == 2
    err = capsys.readouterr().err
    assert "docker is not installed" in err
    assert "omit --sandbox" in err.lower()
    assert "Traceback" not in err


def test_cli_sandbox_help_mentions_first_build(capsys):
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    else:
        raise AssertionError("expected --help to exit")
    out = capsys.readouterr().out
    assert "Chromium" in out or "JavaScript" in out
    assert "Docker" in out or "docker" in out
    assert "sandbox-host" in out


def test_cli_missing_file(tmp_path, capsys):
    missing = tmp_path / "nope.js"
    assert main([str(missing)]) == 2
    err = capsys.readouterr().err
    assert "error: file not found:" in err
    assert "nope.js" in err
    assert "Traceback" not in err


def test_cli_unexpected_error_is_short(tmp_path, monkeypatch, capsys):
    def boom(*_args, **_kwargs):
        raise RuntimeError("simulated crash")

    monkeypatch.setattr("evilbox.cli.deobfuscate", boom)
    src = tmp_path / "x.js"
    src.write_text("var x = 1;\n", encoding="utf-8")
    assert main([str(src), "--lang", "js"]) == 2
    err = capsys.readouterr().err
    assert "error: unexpected failure (RuntimeError): simulated crash" in err
    assert "Traceback" not in err

