import clearkey.scan as S
import clearkey.bulk as B
from clearkey.model import Finding


def test_pages_mode_folds_integration(monkeypatch):
    monkeypatch.setattr(S, "_integration_tools", lambda opts: [(
        "nuclei",
        lambda root, opts: ([Finding("NUCLEI:x", "HIGH", "high", "vuln", "X",
                                     root, provider="nuclei")], []))])
    monkeypatch.setattr(B, "_scan_page", lambda cli, url, reveal, sink=None: ([], []))
    o = S.Options(nuclei_bin="nuclei", wpscan=False)
    findings, errors, _ = B.scan_pages(["https://ex.com/a", "https://ex.com/b"], o,
                                       client_factory=lambda: object())
    assert any(f.rule == "NUCLEI:x" for f in findings)


class _R:
    body = b"contenu recupere avec un secret"
    ctype = "text/html"


class _Cli:
    def fetch(self, url, follow=True):
        return _R()


def test_pages_mode_runs_trufflehog_and_cleans_up(monkeypatch):
    import os
    from clearkey.integrations import trufflehog
    captured = {}

    def fake_th_run(sink, opts):
        captured["files"] = len(os.listdir(sink.dir))
        captured["dir"] = sink.dir
        return ([Finding("TRUFFLEHOG:AWS", "CRITICAL", "high", "secret", "AWS",
                         "https://ex.com", provider="AWS", status="active")], [])
    monkeypatch.setattr(trufflehog, "run", fake_th_run)

    o = S.Options(trufflehog_bin="trufflehog", nuclei=False, wpscan=False)
    findings, errors, _ = B.scan_pages(["https://ex.com/a", "https://ex.com/b"], o,
                                       client_factory=lambda: _Cli())
    assert captured["files"] == 1              # 2 pages, contenu identique → 1 fichier (dedup)
    assert any(f.rule == "TRUFFLEHOG:AWS" for f in findings)
    assert not os.path.exists(captured["dir"])  # sink nettoyé


def test_async_mode_runs_trufflehog_and_cleans_up(monkeypatch):
    import os
    from clearkey.integrations import trufflehog
    captured = {}

    def fake_th_run(sink, opts):
        captured["dir"] = sink.dir
        return ([Finding("TRUFFLEHOG:S", "CRITICAL", "high", "secret", "S",
                         "u", provider="S", status="active")], [])
    monkeypatch.setattr(trufflehog, "run", fake_th_run)

    o = S.Options(trufflehog_bin="trufflehog", nuclei=False, wpscan=False)
    findings, errors, _ = B.scan_pages_async(["https://ex.com/a"], o,
                                             client_factory=lambda: _Cli())
    assert any(f.rule == "TRUFFLEHOG:S" for f in findings)
    assert not os.path.exists(captured["dir"])  # sink nettoyé
