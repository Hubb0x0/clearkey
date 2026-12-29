"""Rendus : table (terminal), json, html, sarif, junit."""
from __future__ import annotations

import html as _html
import json as _json
from xml.sax.saxutils import escape, quoteattr

from .model import Finding, SEVERITIES, rank

_COUNTS_ORDER = SEVERITIES


def _as_dict(f: Finding) -> dict:
    return {"rule": f.rule, "severity": f.severity, "confidence": f.confidence,
            "category": f.category, "title": f.title, "source": f.source,
            "provider": f.provider, "status": f.status, "scope": f.scope,
            "occurrences": f.occurrences, "locations": f.places, "change": f.change}


def counts(findings: list[Finding]) -> dict:
    out = {s: 0 for s in _COUNTS_ORDER}
    for f in findings:
        out[f.severity] += 1
    return out


def table(findings: list[Finding], errors: list[str]) -> str:
    lines = []
    for f in findings:
        prov = f" [{f.provider}]" if f.provider else ""
        st = f.status + (f" · {f.scope}" if f.scope else "")
        status = f" ({st})" if st else ""
        if f.occurrences > 1:
            shown = "\n".join(f"         {s}" for s in f.places[:5])
            if f.occurrences > 5:
                shown += f"\n         … (+{f.occurrences - 5})"
            where = f"      -> {f.occurrences} emplacements :\n{shown}"
        else:
            where = f"      -> {f.source}"
        tag = " [nouveau]" if f.change == "new" else ""
        lines.append(f"  {f.severity:<8} {f.confidence:<6} {f.rule}{prov}{status}{tag}\n"
                     f"      {f.title}\n{where}")
    c = counts(findings)
    head = (f"{len(findings)} identifiant(s)/exposition(s)   "
            + "  ".join(f"{s}: {c[s]}" for s in _COUNTS_ORDER))
    body = "\n".join(lines) if lines else "  aucun identifiant exposé trouvé"
    out = head + "\n\n" + body
    if errors:
        out += "\n\nAvertissements :\n" + "\n".join(f"  - {e}" for e in errors[:40])
        if len(errors) > 40:
            out += f"\n  … (+{len(errors) - 40})"
    return out


def to_json(findings: list[Finding], errors: list[str]) -> str:
    return _json.dumps({"findings": [_as_dict(f) for f in findings],
                        "summary": counts(findings), "errors": errors},
                       indent=2, ensure_ascii=False)


_HTML_COLOR = {"CRITICAL": "#b00020", "HIGH": "#d84315", "MEDIUM": "#ef6c00",
               "LOW": "#2e7d32", "INFO": "#607d8b"}


def to_html(findings: list[Finding], errors: list[str]) -> str:
    c = counts(findings)
    rows = []
    for f in findings:
        color = _HTML_COLOR.get(f.severity, "#333")
        if f.occurrences > 1:
            shown = "<br>".join(_html.escape(s) for s in f.places[:10])
            if f.occurrences > 10:
                shown += f"<br>… (+{f.occurrences - 10})"
            loc = f"<small>{f.occurrences} emplacements :<br>{shown}</small>"
        else:
            loc = f"<small>{_html.escape(f.source)}</small>"
        rows.append(
            f"<tr><td><span class=sev style='background:{color}'>{f.severity}</span></td>"
            f"<td>{f.confidence}</td><td>{_html.escape(f.provider or '—')}</td>"
            f"<td><code>{_html.escape(f.rule)}</code></td>"
            f"<td>{_html.escape(f.status + (' · ' + f.scope if f.scope else '') or '')}</td>"
            f"<td>{_html.escape(f.title)}<br>{loc}</td></tr>")
    summary = " · ".join(f"{s}: {c[s]}" for s in _COUNTS_ORDER)
    errs = "".join(f"<li>{_html.escape(e)}</li>" for e in errors)
    return f"""<!DOCTYPE html><html lang=fr><head><meta charset=utf-8>
<title>clearkey — rapport</title><style>
body{{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#1a1a1a}}
h1{{font-size:1.3rem}} table{{border-collapse:collapse;width:100%;margin-top:1rem}}
th,td{{text-align:left;padding:.5rem;border-bottom:1px solid #eee;vertical-align:top}}
th{{font-size:.8rem;text-transform:uppercase;color:#666}}
.sev{{color:#fff;padding:.1rem .45rem;border-radius:.3rem;font-size:.78rem;font-weight:600}}
code{{background:#f4f4f4;padding:.05rem .3rem;border-radius:.2rem}}
small{{color:#888}} .s{{color:#555}}</style></head><body>
<h1>clearkey — identifiants exposés</h1>
<p class=s>{len(findings)} résultat(s) — {summary}</p>
<table><thead><tr><th>Sévérité</th><th>Confiance</th><th>Fournisseur</th><th>Règle</th>
<th>Statut</th><th>Détail / emplacement</th></tr></thead><tbody>
{''.join(rows) or '<tr><td colspan=6>Aucun identifiant exposé trouvé.</td></tr>'}
</tbody></table>
{('<h2>Avertissements</h2><ul>' + errs + '</ul>') if errs else ''}
<p class=s>Les valeurs des secrets ne sont jamais incluses dans ce rapport.</p>
</body></html>"""


def to_sarif(findings: list[Finding], errors: list[str]) -> str:
    level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
             "LOW": "note", "INFO": "note"}
    rules, ids = [], set()
    for f in findings:
        if f.rule not in ids:
            ids.add(f.rule)
            rules.append({"id": f.rule, "name": f.rule})
    results = [{
        "ruleId": f.rule,
        "level": level.get(f.severity, "warning"),
        "message": {"text": f"{f.title} [confiance: {f.confidence}]"
                            + (f" [statut: {f.status}]" if f.status else "")
                            + (f" [scope: {f.scope}]" if f.scope else "")},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": s}}}
                      for s in f.places],
    } for f in findings]
    doc = {"version": "2.1.0",
           "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "clearkey", "informationUri":
                     "https://github.com/", "rules": rules}}, "results": results}]}
    return _json.dumps(doc, indent=2, ensure_ascii=False)


def to_junit(findings: list[Finding], errors: list[str]) -> str:
    cases = []
    for f in findings:
        name = quoteattr(f"{f.rule} @ {f.source}")
        msg = quoteattr(f.title)
        cases.append(f'    <testcase classname="clearkey.{escape(f.severity)}" name={name}>\n'
                     f'      <failure message={msg}>{escape(f.title)}\n{escape(f.source)}</failure>\n'
                     f'    </testcase>')
    body = "\n".join(cases)
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<testsuite name="clearkey" tests="{len(findings)}" failures="{len(findings)}">\n'
            f'{body}\n</testsuite>\n')


def render(fmt: str, findings: list[Finding], errors: list[str]) -> str:
    return {"table": table, "json": to_json, "html": to_html,
            "sarif": to_sarif, "junit": to_junit}[fmt](findings, errors)
