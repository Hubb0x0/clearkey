import pathlib

from clearkey.integrations import wpscan


def _fx():
    return (pathlib.Path(__file__).parent / "fixtures" / "wpscan_sample.json").read_text()


def test_parse_plugin_vuln_with_cve():
    fs = wpscan.parse(_fx(), "https://ex.com")
    v = next(f for f in fs if f.rule == "WPSCAN:VULN")
    assert "CF7 XSS" in v.title and "2024-1234" in v.title and v.severity == "HIGH"


def test_parse_users_and_exposure():
    fs = wpscan.parse(_fx(), "https://ex.com")
    assert any(f.rule == "WPSCAN:USERS" for f in fs)
    assert any(f.rule == "WPSCAN:EXPOSURE" for f in fs)


def test_parse_non_wordpress_is_empty():
    assert wpscan.parse('{"not":"wp"}', "https://ex.com") == []
    assert wpscan.parse("", "https://ex.com") == []
    assert wpscan.parse("garbage{", "https://ex.com") == []
