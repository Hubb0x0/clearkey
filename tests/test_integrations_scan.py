import clearkey.scan as S
from clearkey.model import Finding


def _fake(root, opts):
    return ([Finding("NUCLEI:x", "HIGH", "high", "vuln", "X", root, provider="nuclei")], [])


def test_scan_folds_integration_findings(monkeypatch):
    monkeypatch.setattr(S, "_integration_tools", lambda opts: [("nuclei", _fake)])
    o = S.Options(nuclei_bin="nuclei", wpscan=False, do_wayback=False,
                  do_buckets=False, deep=False)
    findings, errors, _ = S.scan(["https://ex.invalid"], o)
    assert any(f.rule == "NUCLEI:x" for f in findings)


def test_run_integrations_bounded(monkeypatch):
    import threading
    import time
    live = {"n": 0, "max": 0}
    lock = threading.Lock()

    def slow(root, opts):
        with lock:
            live["n"] += 1
            live["max"] = max(live["max"], live["n"])
        time.sleep(0.05)
        with lock:
            live["n"] -= 1
        return ([], [])
    monkeypatch.setattr(S, "_integration_tools", lambda opts: [("nuclei", slow)])
    o = S.Options(nuclei_bin="nuclei", wpscan=False, integration_workers=2)
    S.run_integrations([f"https://h{i}.ex" for i in range(10)], o)
    assert live["max"] <= 2


def test_scan_joins_integration_thread_even_on_base_exception(monkeypatch):
    import time
    import pytest
    done = {"flag": False}

    def tool(root, opts):
        time.sleep(0.15)
        done["flag"] = True
        return ([], [])
    monkeypatch.setattr(S, "_integration_tools", lambda opts: [("nuclei", tool)])

    def boom(u, make, opts, reveal, progress, sink=None):
        raise KeyboardInterrupt()
    monkeypatch.setattr(S, "scan_url", boom)
    o = S.Options(nuclei_bin="nuclei", wpscan=False)
    with pytest.raises(KeyboardInterrupt):
        S.scan(["https://ex.com"], o)
    assert done["flag"] is True   # thread d'intégration joint avant de propager


def test_scan_runs_trufflehog_on_fed_sink(monkeypatch):
    import os
    from clearkey.integrations import trufflehog
    from clearkey.model import Finding
    captured = {}

    def fake_scan_url(u, make, opts, reveal, progress, sink=None):
        sink.add(u, "contenu récupéré avec un secret")
        return ([], [])
    monkeypatch.setattr(S, "scan_url", fake_scan_url)

    def fake_th_run(sink, opts):
        captured["files"] = len(os.listdir(sink.dir))
        return ([Finding("TRUFFLEHOG:AWS", "CRITICAL", "high", "secret",
                          "AWS", "https://ex.com", provider="AWS", status="active")], [])
    monkeypatch.setattr(trufflehog, "run", fake_th_run)

    o = S.Options(trufflehog_bin="trufflehog", nuclei=False, wpscan=False)
    findings, errors, _ = S.scan(["https://ex.com"], o)
    assert captured["files"] == 1                         # sink alimenté pendant le scan
    assert any(f.rule == "TRUFFLEHOG:AWS" for f in findings)


def test_scan_cleans_up_sink_on_success(monkeypatch):
    import os
    from clearkey.integrations import trufflehog
    holder = {}
    monkeypatch.setattr(S, "scan_url", lambda *a, **k: ([], []))

    def fake_th_run(sink, opts):
        holder["dir"] = sink.dir
        return ([], [])
    monkeypatch.setattr(trufflehog, "run", fake_th_run)

    o = S.Options(trufflehog_bin="trufflehog", nuclei=False, wpscan=False)
    S.scan(["https://ex.com"], o)
    assert holder["dir"] and not os.path.exists(holder["dir"])


def test_scan_cleans_up_sink_on_base_exception(monkeypatch):
    import os
    import pytest
    from clearkey.integrations import trufflehog
    holder = {}
    orig = trufflehog.ContentSink

    class Probe(orig):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            holder["dir"] = self.dir
    monkeypatch.setattr(trufflehog, "ContentSink", Probe)

    def boom(*a, **k):
        raise KeyboardInterrupt()
    monkeypatch.setattr(S, "scan_url", boom)

    o = S.Options(trufflehog_bin="trufflehog", nuclei=False, wpscan=False)
    with pytest.raises(KeyboardInterrupt):
        S.scan(["https://ex.com"], o)
    assert not os.path.exists(holder["dir"])   # sink nettoyé même sur Ctrl-C
