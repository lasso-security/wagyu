import io

from wagyu import __version__, banner, cli


class _Tty(io.StringIO):
    def isatty(self):
        return True


def test_banner_is_pure_ascii_and_names_the_tool():
    text = banner.render(__version__)
    assert all(ord(c) < 128 for c in text)
    assert "A WAG Scanner" in text
    assert f"v{__version__}" in text
    assert "\\_/\\_/" in text  # the W of the WAGYU wordmark


def test_banner_only_for_a_person_at_a_terminal(monkeypatch):
    monkeypatch.delenv("WAGYU_NO_BANNER", raising=False)
    assert banner.wanted(_Tty())
    assert not banner.wanted(io.StringIO())                 # piped
    assert not banner.wanted(_Tty(), json_output=True)      # JSON stays machine-readable
    assert not banner.wanted(_Tty(), disabled=True)         # --no-banner
    monkeypatch.setenv("WAGYU_NO_BANNER", "1")
    assert not banner.wanted(_Tty())


def test_bare_wagyu_prints_banner_and_help(capsys, monkeypatch):
    monkeypatch.delenv("WAGYU_NO_BANNER", raising=False)
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    assert "A WAG Scanner" in out and "usage: wagyu" in out


def test_bare_wagyu_no_banner(capsys):
    assert cli.main(["--no-banner"]) == 0
    out = capsys.readouterr().out
    assert "A WAG Scanner" not in out and "usage: wagyu" in out


def test_commands_print_banner_to_stderr_on_a_terminal(monkeypatch, capsys):
    monkeypatch.delenv("WAGYU_NO_BANNER", raising=False)
    monkeypatch.setattr(cli.sys, "stderr", _Tty())
    assert cli.main(["checklist"]) == 0
    assert "A WAG Scanner" in cli.sys.stderr.getvalue()
    assert "A WAG Scanner" not in capsys.readouterr().out   # stdout stays clean for pipes


def test_no_banner_when_stderr_is_not_a_terminal(capsys):
    assert cli.main(["checklist"]) == 0
    captured = capsys.readouterr()
    assert "A WAG Scanner" not in captured.out + captured.err


def test_no_banner_accepted_after_the_command(monkeypatch):
    monkeypatch.delenv("WAGYU_NO_BANNER", raising=False)
    monkeypatch.setattr(cli.sys, "stderr", _Tty())
    assert cli.main(["checklist", "--no-banner"]) == 0
    assert cli.main(["--no-banner", "checklist"]) == 0
    assert "A WAG Scanner" not in cli.sys.stderr.getvalue()


def test_dash_h_shows_the_same_screen_as_bare_wagyu(capsys, monkeypatch):
    monkeypatch.delenv("WAGYU_NO_BANNER", raising=False)
    assert cli.main([]) == 0
    bare = capsys.readouterr().out
    try:
        cli.main(["-h"])
    except SystemExit as e:
        assert e.code == 0
    dash_h = capsys.readouterr().out
    assert bare == dash_h
    for text in ("A WAG Scanner", "usage: wagyu <command> [options]", "commands:",
                 "examples:", "exit codes:", "wagyu <command> -h"):
        assert text in dash_h


def test_no_banner_and_env_hide_banner_on_help(capsys, monkeypatch):
    monkeypatch.delenv("WAGYU_NO_BANNER", raising=False)
    try:
        cli.main(["--no-banner", "-h"])
    except SystemExit:
        pass
    assert "A WAG Scanner" not in capsys.readouterr().out
    monkeypatch.setenv("WAGYU_NO_BANNER", "1")
    cli.main([])
    out = capsys.readouterr().out
    assert "A WAG Scanner" not in out and "examples:" in out


def test_each_command_help_has_examples(capsys):
    for cmd in ("passive", "active", "keygen", "forge"):
        try:
            cli.main([cmd, "-h"])
        except SystemExit as e:
            assert e.code == 0
        out = capsys.readouterr().out
        assert out.startswith(f"usage: wagyu {cmd} ")
        assert "example" in out and f"wagyu {cmd}" in out.split("example", 1)[1]
