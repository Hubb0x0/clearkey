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
