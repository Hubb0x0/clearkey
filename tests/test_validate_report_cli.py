import json

import pytest

from clearkey import report, validate
from clearkey.cli import main
from clearkey.model import Finding


# --- validate ----------------------------------------------------------------
def test_validate_sendgrid_active():
    key = "SG." + "AbCdEfGh12345678" + "." + "ZzYyXxWw0011223344556677889900aabb"
    calls = {}

    def fake_get(url, headers):
        calls["url"] = url
        return 200

    out = validate.check_line(f'k="{key}"', get=fake_get)
    assert any(name == "SendGrid" and status == "active" for name, _m, status in out)
    assert "sendgrid.com" in calls["url"]


def test_validate_twilio_pair():
    line = 'Client("AC' + "a" * 32 + '", "' + "b" * 32 + '")'
    out = validate.check_line(line, get=lambda u, h: 200)
    assert any(n == "Twilio" and s == "active" for n, _m, s in out)


def test_check_reveals_builds_findings():
    key = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    f, e = validate.check_reveals([("app.js", f'k={key}', [])], get=lambda u, h: 200)
    assert any(x.rule == "KEY_LIVE" and x.status == "active" for x in f)


# --- report ------------------------------------------------------------------
def _sample():
    return [Finding("SMTP_CREDENTIAL", "HIGH", "medium", "secret",
                    "Identifiant e-mail en clair (SendGrid) : smtp_pass", "https://ex/.env",
                    provider="SendGrid")]


def test_report_json_valid():
    data = json.loads(report.render("json", _sample(), ["warn"]))
    assert data["findings"][0]["provider"] == "SendGrid"
    assert data["summary"]["HIGH"] == 1


def test_report_sarif_and_junit_wellformed():
    sarif = json.loads(report.render("sarif", _sample(), []))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    import xml.dom.minidom as m
    m.parseString(report.render("junit", _sample(), []))  # ne lève pas => XML valide


def test_report_html_contains_no_value():
    html = report.render("html", _sample(), [])
    assert "SendGrid" in html and "<table" in html


# --- cli ---------------------------------------------------------------------
def test_cli_reads_targets_from_file(tmp_path, monkeypatch):
    f = tmp_path / "urls.txt"
    f.write_text("https://a.test\n# commentaire\nhttps://b.test\n")
    captured = {}

    def fake_scan(urls, opts, reveal=None, progress=None, checkpoint=None, recon=None):
        captured["urls"] = urls
        return [], [], reveal
    monkeypatch.setattr("clearkey.cli.scan", fake_scan)
    rc = main([str(f), "--i-own-these-assets", "--fast"])
    assert rc == 0 and captured["urls"] == ["https://a.test", "https://b.test"]


def test_cli_show_secrets_refused_with_output(tmp_path):
    rc = main(["https://a.test", "--i-own-these-assets", "--show-secrets",
               "-o", str(tmp_path / "r.txt")])
    assert rc == 2  # ClearkeyError


def test_cli_fail_on_gate(monkeypatch):
    def fake_scan(urls, opts, reveal=None, progress=None, checkpoint=None, recon=None):
        return [Finding("X", "HIGH", "high", "secret", "t", "s")], [], reveal
    monkeypatch.setattr("clearkey.cli.scan", fake_scan)
    assert main(["https://a.test", "--i-own-these-assets", "--fast", "--fail-on", "high"]) == 1
    assert main(["https://a.test", "--i-own-these-assets", "--fast", "--fail-on", "critical"]) == 0


def test_cli_out_dir_writes_three_reports(tmp_path, monkeypatch):
    def fake_scan(urls, opts, reveal=None, progress=None, checkpoint=None, recon=None):
        return [Finding("X", "HIGH", "high", "secret", "t", "s")], [], reveal
    monkeypatch.setattr("clearkey.cli.scan", fake_scan)
    d = tmp_path / "resultats" / "run1"
    rc = main(["https://a.test", "--i-own-these-assets", "--fast", "--out-dir", str(d)])
    assert rc == 0
    assert (d / "rapport.html").exists() and (d / "rapport.sarif").exists()
    data = json.loads((d / "rapport.json").read_text(encoding="utf-8"))
    assert data["findings"][0]["rule"] == "X"


def test_cli_min_confidence_filters_display(monkeypatch, capsys):
    def fake_scan(urls, opts, reveal=None, progress=None, checkpoint=None, recon=None):
        return ([Finding("A", "HIGH", "high", "secret", "haute", "s1"),
                 Finding("B", "LOW", "low", "secret", "faible", "s2")], [], reveal)
    monkeypatch.setattr("clearkey.cli.scan", fake_scan)
    main(["https://a.test", "--i-own-these-assets", "--fast", "--min-confidence", "high"])
    out = capsys.readouterr().out
    assert "haute" in out and "faible" not in out


def test_check_reveals_validates_each_key_once(monkeypatch):
    # une clé vue sur 100 pages ne doit déclencher qu'UNE validation réseau
    calls = []
    def fake_detailed(line, get):
        calls.append(line)
        return []
    monkeypatch.setattr(validate, "_detailed", fake_detailed)
    line = "SENDGRID_API_KEY=SG.abcdef"
    validate.check_reveals([(f"https://s/p{i}", line, []) for i in range(100)])
    assert len(calls) == 1
    # deux clés distinctes = deux validations
    calls.clear()
    validate.check_reveals([("u1", "K1", []), ("u2", "K2", []), ("u3", "K1", [])])
    assert len(calls) == 2
