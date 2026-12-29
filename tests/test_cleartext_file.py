import os
import pathlib

from clearkey.cli import _write_cleartext_file


def test_writes_structured_file_with_header(tmp_path):
    reveal = [("app.js", 'k="SG.REAL.SECRET"', [], "HIGH", "SendGrid", "clé")]
    p = _write_cleartext_file(str(tmp_path), reveal)
    txt = pathlib.Path(p).read_text(encoding="utf-8")
    assert "EN CLAIR" in txt and "SG.REAL.SECRET" in txt and "VRAIS SECRETS" in txt


def test_no_file_when_reveal_empty(tmp_path):
    assert _write_cleartext_file(str(tmp_path), []) is None
    assert not (tmp_path / "secrets-en-clair.txt").exists()


def test_permissions_posix(tmp_path):
    if os.name != "posix":
        return
    p = _write_cleartext_file(str(tmp_path), [("s", "line", [], "HIGH", "", "t")])
    assert (os.stat(p).st_mode & 0o777) == 0o600
