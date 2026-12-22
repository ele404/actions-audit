"""Uscite: riepilogo sul terminale, JSON, Markdown e SARIF.

Tutto quello che viene dai workflow (nomi di job e step, espressioni, percorsi) e' scritto
da altri quando si analizza un repo altrui: sul terminale i caratteri di controllo
diventano visibili, nel Markdown la sintassi viene neutralizzata.
SARIF e' il formato che GitHub legge nella scheda Security -> Code scanning.
"""

import re

from . import __version__
from .model import RANK, SEVERITIES
from .rules import RULES

MD_SPECIAL = re.compile(r"([\\`*_\[\]<>!#|])")
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub ordina gli avvisi di sicurezza con questo numero (scala CVSS 0-10)
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
HOME = "https://github.com/ele404/actions-audit"
# gravita' massima che ogni regola puo' dare
RULE_SEVERITY = {"AA001": "critical", "AA002": "high", "AA003": "medium", "AA004": "high",
                 "AA005": "high", "AA006": "medium", "AA007": "high", "AA008": "high",
                 "AA009": "medium", "AA010": "info"}


def term_safe(text, keep_newlines=False):
    """
    Testo scritto da altri, reso innocuo per il terminale: i caratteri di controllo
    diventano visibili (ESC -> \\x1b), cosi' una sequenza ANSI nel nome di uno step non
    puo' cancellare lo schermo o nascondere righe dell'output.
    """
    out = []
    for ch in str(text):
        if ch.isprintable() or (keep_newlines and ch in "\n\t"):
            out.append(ch)
        else:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    return "".join(out)


def md_escape(text):
    """Testo sicuro in una tabella Markdown: niente |, a capo, link, immagini o HTML."""
    text = term_safe(str(text).replace("\r", " ").replace("\n", " "))
    return MD_SPECIAL.sub(r"\\\1", text).strip()


def counts(findings):
    result = {s: 0 for s in SEVERITIES}
    for f in findings:
        result[f.severity] += 1
    return result


def sort_key(finding):
    return (-RANK[finding.severity], finding.file, finding.line, finding.rule)


def print_summary(result, out):
    # sul terminale raggruppo per file: prima i file con il finding piu' grave
    worst = {}
    for f in result["findings"]:
        worst[f.file] = max(worst.get(f.file, 0), RANK[f.severity])
    findings = sorted(result["findings"], key=lambda f: (-worst[f.file], f.file, -RANK[f.severity], f.line))
    print(f"Scanned {result['scanned']} workflow file(s).", file=out)
    if result.get("suppressed"):
        print(f"{result['suppressed']} finding(s) accepted with an actions-audit: ignore comment.", file=out)
    for problem in result["errors"]:
        print(f"[!] {term_safe(problem)}", file=out)
    if not findings:
        print("No findings at or above the chosen severity.", file=out)
        return
    current = None
    for f in findings:
        if f.file != current:
            current = f.file
            print(f"\n{term_safe(f.file)}", file=out)
        where = f"line {f.line}" if f.line else "line ?"
        context = " / ".join(term_safe(x) for x in (f.job, f.step) if x)
        print(f"  {f.severity.upper():8} {f.rule} {where:9} {context}", file=out)
        print(f"           {term_safe(f.message)}", file=out)
    c = counts(findings)
    print("\n" + ", ".join(f"{c[s]} {s}" for s in reversed(SEVERITIES) if c[s]), file=out)


def to_json(result):
    return {
        "tool": "actions-audit",
        "version": __version__,
        "scanned": result["scanned"],
        "suppressed": result.get("suppressed", 0),
        "errors": result["errors"],
        "counts": counts(result["findings"]),
        "findings": [f.to_dict() for f in sorted(result["findings"], key=sort_key)],
    }


def to_markdown(result):
    findings = sorted(result["findings"], key=sort_key)
    c = counts(findings)
    lines = ["# GitHub Actions audit", "",
             f"Workflow files scanned: {result['scanned']}. Findings: "
             + (", ".join(f"{c[s]} {s}" for s in reversed(SEVERITIES) if c[s]) or "none") + ".", ""]
    if result["errors"]:
        lines += ["Files that could not be read:", ""]
        lines += [f"- {md_escape(e)}" for e in result["errors"]] + [""]
    if findings:
        lines += ["| Severity | Rule | File | Line | Job / step | Finding |",
                  "|---|---|---|---|---|---|"]
        for f in findings:
            context = " / ".join(md_escape(x) for x in (f.job, f.step) if x)
            lines.append(f"| {f.severity} | {f.rule} | {md_escape(f.file)} | {f.line or ''} | "
                         f"{context} | {md_escape(f.message)} |")
        lines.append("")
    lines += [("Rules are explained, with examples and fixes, in "
               f"[docs/rules.md]({HOME}/blob/main/docs/rules.md)."), ""]
    return "\n".join(lines)


def to_sarif(result):
    # GitHub legge la gravita' dalla regola, non dal singolo risultato: alla regola do la
    # gravita' piu' alta che puo' avere; quella del singolo caso resta in "level".
    rules = [{
        "id": rule_id,
        "name": slug,
        "shortDescription": {"text": title},
        "helpUri": f"{HOME}/blob/main/docs/rules.md#{rule_id.lower()}-{slug}",
        "defaultConfiguration": {"level": SARIF_LEVEL[RULE_SEVERITY[rule_id]]},
        "properties": {"tags": ["security", "github-actions"],
                       "security-severity": SECURITY_SEVERITY[RULE_SEVERITY[rule_id]]},
    } for rule_id, (slug, title) in RULES.items()]
    results = []
    for f in sorted(result["findings"], key=sort_key):
        location = {"physicalLocation": {"artifactLocation": {"uri": f.file.replace("\\", "/")}}}
        if f.line:
            location["physicalLocation"]["region"] = {"startLine": f.line}
        results.append({
            "ruleId": f.rule,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [location],
            "properties": {"security-severity": SECURITY_SEVERITY[f.severity],
                           "severity": f.severity, "job": f.job, "step": f.step},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "actions-audit", "version": __version__,
                                "informationUri": HOME, "rules": rules}},
            "results": results,
        }],
    }
