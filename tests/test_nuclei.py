from clearkey.integrations import nuclei


def _fx():
    import pathlib
    return (pathlib.Path(__file__).parent / "fixtures" / "nuclei_sample.jsonl").read_text()


def test_parse_maps_severity_and_location():
    fs = nuclei.parse(_fx(), "https://ex.com")
    r = {f.rule: f for f in fs}
    assert r["NUCLEI:git-config"].severity == "HIGH"
    assert r["NUCLEI:git-config"].source.endswith("/.git/config")
    assert r["NUCLEI:tech-detect"].severity == "INFO"


def test_parse_tolerates_truncated_lines():
    assert len(nuclei.parse(_fx(), "https://ex.com")) == 2  # la 3e (tronquée) ignorée


def test_parse_never_leaks_extracted_values():
    for f in nuclei.parse(_fx(), "https://ex.com"):
        assert "FAKE.SECRET" not in (f.title + f.source + f.rule + f.provider)


def test_run_uses_runner(monkeypatch):
    monkeypatch.setattr(nuclei.runner, "run_tool", lambda argv, t: (_fx(), None))

    class O:
        nuclei_bin = "nuclei"
        nuclei_args = ""
        nuclei_timeout = 300
        timeout = 15
        delay = 0.0
    fs, errs = nuclei.run("https://ex.com", O())
    assert any(f.rule == "NUCLEI:git-config" for f in fs) and errs == []


def test_parse_tolerates_non_dict_info():
    fs = nuclei.parse('{"template-id":"t","info":[1,2]}', "https://ex.com")   # ne doit PAS lever
    assert any(f.rule == "NUCLEI:t" for f in fs)
    assert fs[0].title == "t"


def test_run_aggressive_injects_dast_and_intrusive(monkeypatch):
    cap = {}
    monkeypatch.setattr(nuclei.runner, "run_tool",
                        lambda argv, t: (cap.__setitem__("argv", argv) or ("", None)))

    class O:
        nuclei_bin = "nuclei"
        nuclei_args = ""
        nuclei_timeout = 300
        timeout = 15
        delay = 0.0
        aggressive = True
    nuclei.run("https://ex.com", O())
    assert "-dast" in cap["argv"] and "intrusive,default-login" in cap["argv"]


def test_run_not_aggressive_has_no_dast(monkeypatch):
    cap = {}
    monkeypatch.setattr(nuclei.runner, "run_tool",
                        lambda argv, t: (cap.__setitem__("argv", argv) or ("", None)))

    class O:
        nuclei_bin = "nuclei"
        nuclei_args = ""
        nuclei_timeout = 300
        timeout = 15
        delay = 0.0
        aggressive = False
    nuclei.run("https://ex.com", O())
    assert "-dast" not in cap["argv"]   # comportement inchangé hors --aggressive


def test_run_http_args_ua_header_cookie_proxy(monkeypatch):
    cap = {}
    monkeypatch.setattr(nuclei.runner, "run_tool",
                        lambda argv, t: (cap.__setitem__("argv", argv) or ("", None)))

    class O:
        nuclei_bin = "nuclei"; nuclei_args = ""; nuclei_timeout = 300
        timeout = 15; delay = 0.0; aggressive = False
        user_agent = "MonBot/1"; random_user_agent = False
        headers = ("X-Audit: clearkey",); cookie = "a=b"; proxy = "http://p:8080"
        insecure = False; stealth = False; throttle = 500
    nuclei.run("https://ex.com", O())
    a = cap["argv"]
    assert "-H" in a and "User-Agent: MonBot/1" in a and "X-Audit: clearkey" in a
    assert "Cookie: a=b" in a
    assert a[a.index("-proxy") + 1] == "http://p:8080"
    assert "-rate-limit" in a            # throttle 500ms -> 2 req/s


def test_run_no_http_args_by_default(monkeypatch):
    cap = {}
    monkeypatch.setattr(nuclei.runner, "run_tool",
                        lambda argv, t: (cap.__setitem__("argv", argv) or ("", None)))

    class O:
        nuclei_bin = "nuclei"; nuclei_args = ""; nuclei_timeout = 300
        timeout = 15; delay = 0.0; aggressive = False
    nuclei.run("https://ex.com", O())
    a = cap["argv"]
    assert "-H" not in a and "-proxy" not in a   # UA par défaut non forcé
