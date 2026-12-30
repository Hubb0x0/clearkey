from clearkey.cli import build_parser
from clearkey.scan import Options
from clearkey.integrations import resolve_binaries


def test_parser_has_new_flags():
    a = build_parser().parse_args(
        ["ex.com", "--no-nuclei", "--wpscan-args", "-e vp", "--integration-workers", "2"])
    assert a.no_nuclei and a.wpscan_args == "-e vp" and a.integration_workers == 2


def test_resolve_sets_none_when_absent(monkeypatch):
    import clearkey.integrations as I
    monkeypatch.setattr(I.runner, "resolve", lambda n, o: None)
    o = Options()
    msgs = []
    resolve_binaries(o, emit=msgs.append)
    assert o.nuclei_bin is None and o.wpscan_bin is None
    assert any("nuclei" in m.lower() for m in msgs)


def test_resolve_warns_active_when_nuclei_present(monkeypatch):
    import clearkey.integrations as I
    monkeypatch.setattr(I.runner, "resolve", lambda n, o: "/usr/bin/" + n)
    o = Options()
    msgs = []
    resolve_binaries(o, emit=msgs.append)
    assert o.nuclei_bin and any("actif" in m.lower() for m in msgs)


def test_parser_has_trufflehog_flags():
    a = build_parser().parse_args(
        ["ex.com", "--no-trufflehog", "--trufflehog-only-verified",
         "--trufflehog-timeout", "120"])
    assert a.no_trufflehog and a.trufflehog_only_verified and a.trufflehog_timeout == 120


def test_resolve_trufflehog_absent(monkeypatch):
    import clearkey.integrations as I
    monkeypatch.setattr(I.runner, "resolve", lambda n, o: None)
    o = Options()
    msgs = []
    resolve_binaries(o, emit=msgs.append)
    assert o.trufflehog_bin is None and any("trufflehog" in m.lower() for m in msgs)


def test_resolve_trufflehog_present(monkeypatch):
    import clearkey.integrations as I
    monkeypatch.setattr(I.runner, "resolve", lambda n, o: "/usr/bin/" + n)
    o = Options()
    msgs = []
    resolve_binaries(o, emit=msgs.append)
    assert o.trufflehog_bin == "/usr/bin/trufflehog"


def test_parser_has_aggressive_flags():
    a = build_parser().parse_args(
        ["ex.com", "--aggressive", "--wpscan-passwords", "/w/p.txt",
         "--wpscan-usernames", "root"])
    assert a.aggressive and a.wpscan_passwords == "/w/p.txt" and a.wpscan_usernames == "root"
