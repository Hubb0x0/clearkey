import os
import pathlib

from clearkey.integrations import trufflehog


def _fx():
    return (pathlib.Path(__file__).parent / "fixtures" / "trufflehog_sample.jsonl").read_text()


# --- ContentSink ------------------------------------------------------------

def test_sink_dedups_by_content_hash():
    s = trufflehog.ContentSink()
    try:
        s.add("https://ex.com/a.js", "meme contenu")
        s.add("https://ex.com/b.js", "meme contenu")   # doublon de contenu
        files = os.listdir(s.dir)
        assert len(files) == 1
    finally:
        s.cleanup()


def test_sink_manifest_maps_file_to_origin():
    s = trufflehog.ContentSink()
    try:
        s.add("https://ex.com/app.js", "abc")
        name = os.listdir(s.dir)[0]
        assert s.origin_of("/whatever/" + name) == "https://ex.com/app.js"
    finally:
        s.cleanup()


def test_sink_respects_file_cap():
    s = trufflehog.ContentSink(max_files=1)
    try:
        s.add("u1", "contenu 1")
        s.add("u2", "contenu 2")   # dépasse le plafond → ignoré
        assert len(os.listdir(s.dir)) == 1
    finally:
        s.cleanup()


def test_sink_cleanup_removes_dir():
    s = trufflehog.ContentSink()
    d = s.dir
    s.cleanup()
    assert not os.path.exists(d)


# --- parse ------------------------------------------------------------------

class _Sink:
    def origins_of(self, f):
        return {"abc123.txt": ["https://ex.com/app.js"]}.get(os.path.basename(f), [])


def test_parse_maps_detector_and_verified():
    fs = trufflehog.parse(_fx(), _Sink())
    by = {f.rule: f for f in fs}
    assert by["TRUFFLEHOG:AWS"].severity == "CRITICAL"       # Verified → CRITICAL
    assert by["TRUFFLEHOG:AWS"].status == "active"
    assert by["TRUFFLEHOG:AWS"].source == "https://ex.com/app.js"   # file → URL via manifeste
    assert by["TRUFFLEHOG:Stripe"].severity == "HIGH"        # non vérifié


def test_parse_tolerates_truncated_lines():
    assert len(trufflehog.parse(_fx(), _Sink())) == 2   # la 3e (tronquée) ignorée


def test_parse_never_leaks_raw_values():
    for f in trufflehog.parse(_fx(), _Sink()):
        blob = f.title + f.source + f.rule + f.provider + f.status
        assert "FAKE_SECRET" not in blob


# --- run --------------------------------------------------------------------

def test_run_uses_runner(monkeypatch):
    monkeypatch.setattr(trufflehog.runner, "run_tool", lambda argv, t: (_fx(), None))

    class O:
        trufflehog_bin = "trufflehog"
        trufflehog_args = ""
        trufflehog_timeout = 600
        trufflehog_only_verified = False
    s = trufflehog.ContentSink()
    try:
        fs, errs = trufflehog.run(s, O())
        assert any(f.rule == "TRUFFLEHOG:AWS" for f in fs) and errs == []
    finally:
        s.cleanup()


def test_parse_tolerates_non_string_file_field():
    # Un champ "file" non-str (format TruffleHog modifié / JSONL corrompu) ne doit
    # PAS lever : parse/run promettent « ne lève jamais ».
    js = '{"DetectorName":"AWS","Verified":false,"SourceMetadata":{"Data":{"Filesystem":{"file":123}}}}'
    fs = trufflehog.parse(js, _Sink())
    assert fs and fs[0].rule == "TRUFFLEHOG:AWS"


# --- #2/#3 : multi-origine + pas de fuite du chemin temp ---------------------

class _MultiSink:
    def origins_of(self, f):
        if os.path.basename(f) == "abc123.txt":
            return ["https://a.com/x.js", "https://b.com/y.js"]
        return []


class _MissSink:
    def origins_of(self, f):
        return []


def test_parse_emits_one_finding_per_origin_url():
    line = ('{"DetectorName":"AWS","Verified":false,'
            '"SourceMetadata":{"Data":{"Filesystem":{"file":"/t/abc123.txt"}}}}')
    fs = trufflehog.parse(line, _MultiSink())
    srcs = {f.source for f in fs if f.rule == "TRUFFLEHOG:AWS"}
    assert srcs == {"https://a.com/x.js", "https://b.com/y.js"}   # les 2 URL, pas juste la 1re


def test_parse_on_manifest_miss_uses_basename_not_temp_path():
    line = ('{"DetectorName":"AWS",'
            '"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/clearkey-th-xyz/abc123.txt"}}}}')
    fs = trufflehog.parse(line, _MissSink())
    assert fs and "clearkey-th-xyz" not in fs[0].source   # pas le dossier temp
    assert fs[0].source == "abc123.txt"                   # basename seul


def test_sink_records_all_origins_for_same_content():
    s = trufflehog.ContentSink()
    try:
        s.add("https://a.com/1", "même corps")
        s.add("https://b.com/2", "même corps")   # doublon de contenu
        name = os.listdir(s.dir)[0]
        assert s.origins_of("/x/" + name) == ["https://a.com/1", "https://b.com/2"]
        assert s.origin_of("/x/" + name) == "https://a.com/1"   # compat : la première
    finally:
        s.cleanup()
