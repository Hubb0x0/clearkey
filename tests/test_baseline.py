"""Chantier #4 — comparaison à une référence (--baseline)."""
import json

import pytest

from clearkey import baseline, report
from clearkey.model import ClearkeyError, Finding


def _f(rule, title, src="u", provider=""):
    return Finding(rule, "HIGH", "medium", "secret", title, src, provider=provider)


def _write_ref(tmp_path, findings):
    path = tmp_path / "ref.json"
    path.write_text(report.to_json(findings, []), encoding="utf-8")
    return str(path)


def test_annotate_marks_new_same_and_fixed(tmp_path):
    ref = _write_ref(tmp_path, [_f("SMTP_CREDENTIAL", "A"), _f("API_KEY_CREDENTIAL", "B")])
    now = [_f("SMTP_CREDENTIAL", "A"),          # inchangé
           _f("DB_CREDENTIAL", "C")]            # nouveau
    fixed = baseline.annotate(now, ref)
    changes = {f.title: f.change for f in now}
    assert changes == {"A": "same", "C": "new"}
    # B était dans la référence, plus maintenant → corrigé
    assert [t for _, _, t in fixed] == ["B"]


def test_missing_reference_is_clean_error(tmp_path):
    with pytest.raises(ClearkeyError):
        baseline.annotate([_f("X", "t")], str(tmp_path / "absent.json"))


def test_invalid_reference_rejected(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    with pytest.raises(ClearkeyError):
        baseline.annotate([_f("X", "t")], str(bad))


def test_change_field_in_json_and_table(tmp_path):
    ref = _write_ref(tmp_path, [_f("SMTP_CREDENTIAL", "A")])
    now = [_f("DB_CREDENTIAL", "C")]
    baseline.annotate(now, ref)
    data = json.loads(report.to_json(now, []))
    assert data["findings"][0]["change"] == "new"
    assert "[nouveau]" in report.table(now, [])
