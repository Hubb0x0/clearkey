import clearkey.scan as S
import clearkey.bulk as B
from clearkey.model import Finding


def test_pages_mode_folds_integration(monkeypatch):
    monkeypatch.setattr(S, "_integration_tools", lambda opts: [(
        "nuclei",
        lambda root, opts: ([Finding("NUCLEI:x", "HIGH", "high", "vuln", "X",
                                     root, provider="nuclei")], []))])
    monkeypatch.setattr(B, "_scan_page", lambda cli, url, reveal: ([], []))
    o = S.Options(nuclei_bin="nuclei", wpscan=False)
    findings, errors, _ = B.scan_pages(["https://ex.com/a", "https://ex.com/b"], o,
                                       client_factory=lambda: object())
    assert any(f.rule == "NUCLEI:x" for f in findings)
