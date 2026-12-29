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


def test_parse_tolerates_non_dict_references():
    js = '{"plugins":{"p":{"vulnerabilities":[{"title":"X","references":["a"]}]}}}'
    fs = wpscan.parse(js, "https://ex.com")   # ne doit PAS lever
    v = next(f for f in fs if f.rule == "WPSCAN:VULN")
    assert v.title == "X"


def test_parse_cve_as_string_not_exploded():
    js = '{"plugins":{"p":{"vulnerabilities":[{"title":"X","references":{"cve":"2024-1"}}]}}}'
    fs = wpscan.parse(js, "https://ex.com")
    v = next(f for f in fs if f.rule == "WPSCAN:VULN")
    assert v.title == "X"   # cve en chaîne ignorée, pas itérée caractère par caractère


def test_parse_keeps_sibling_plugins_when_one_is_null():
    js = '{"plugins":{"good":{"vulnerabilities":[{"title":"G"}]},"bad":null}}'
    fs = wpscan.parse(js, "https://ex.com")
    assert any(f.title.startswith("G") for f in fs)


def test_run_surfaces_real_error_even_with_findings(monkeypatch):
    monkeypatch.setattr(wpscan.runner, "run_tool",
                        lambda argv, t: (_fx(), "code 1 : boom"))

    class O:
        wpscan_bin = "wpscan"
        wpscan_args = ""
        wpscan_timeout = 600
        wpscan_api_token = ""
    fs, errs = wpscan.run("https://ex.com", O())
    assert fs and errs   # findings gardés ET erreur réelle remontée


def test_run_swallows_benign_vuln_found_exit(monkeypatch):
    monkeypatch.setattr(wpscan.runner, "run_tool",
                        lambda argv, t: (_fx(), "code 5"))

    class O:
        wpscan_bin = "wpscan"
        wpscan_args = ""
        wpscan_timeout = 600
        wpscan_api_token = ""
    fs, errs = wpscan.run("https://ex.com", O())
    assert fs and not errs   # code 5 = vulnérabilités trouvées, pas une erreur
