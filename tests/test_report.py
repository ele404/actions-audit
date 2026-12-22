import io
import json
import unittest

from actions_audit.model import Finding
from actions_audit.report import (
    md_escape,
    print_summary,
    term_safe,
    to_json,
    to_markdown,
    to_sarif,
)
from actions_audit.rules import RULES


def finding(**kw):
    base = dict(rule="AA002", severity="high", title="t", message="msg", file=".github/workflows/a.yml",
                line=7, job="build", step="Echo", evidence="${{ github.event.issue.title }}")
    base.update(kw)
    return Finding(**base)


class ReportTests(unittest.TestCase):
    def result(self, findings, errors=()):
        return {"scanned": 2, "errors": list(errors), "findings": findings}

    def test_json(self):
        data = to_json(self.result([finding(severity="low"), finding()]))
        self.assertEqual(data["counts"]["high"], 1)
        self.assertEqual(data["findings"][0]["severity"], "high")      # piu' gravi prima
        json.dumps(data)

    def test_sarif_structure(self):
        sarif = to_sarif(self.result([finding(), finding(rule="AA003", severity="low", line=0)]))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertEqual(rule_ids, list(RULES))
        for rule in run["tool"]["driver"]["rules"]:
            self.assertRegex(rule["properties"]["security-severity"], r"^\d+\.\d$")
            self.assertIn(rule["defaultConfiguration"]["level"], ("error", "warning", "note"))
        first, second = run["results"]
        self.assertEqual(first["ruleId"], "AA002")
        self.assertEqual(first["level"], "error")
        self.assertEqual(first["locations"][0]["physicalLocation"]["region"]["startLine"], 7)
        self.assertNotIn("region", second["locations"][0]["physicalLocation"])   # riga sconosciuta
        self.assertEqual(second["level"], "note")
        json.dumps(sarif)

    def test_sarif_uses_forward_slashes(self):
        sarif = to_sarif(self.result([finding(file=".github\\workflows\\a.yml")]))
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, ".github/workflows/a.yml")

    def test_markdown_escapes_workflow_text(self):
        md = to_markdown(self.result([finding(step="x | y ![i](http://evil.example/p.png)",
                                              job="<script>alert(1)</script>")]))
        self.assertNotIn("![i](", md)
        self.assertNotIn("<script>", md)
        rows = [line for line in md.splitlines() if line.startswith("| high")]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].count("|") - rows[0].count("\\|"), 7)    # 6 colonne

    def test_markdown_lists_errors(self):
        md = to_markdown(self.result([], errors=["bad.yml: invalid YAML"]))
        self.assertIn("bad.yml: invalid YAML", md)
        self.assertIn("none", md)

    def test_terminal_output_has_no_control_characters(self):
        out = io.StringIO()
        print_summary(self.result([finding(step="evil\x1b[2J\x07", message="m\x1b]0;x\x07")],
                                  errors=["f\x1b[31m.yml: x"]), out)
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        self.assertIn("\\x1b", text)

    def test_helpers(self):
        self.assertEqual(term_safe("a\tb"), "a\\x09b")
        self.assertEqual(term_safe("a\nb", keep_newlines=True), "a\nb")
        self.assertEqual(md_escape("[x](y)"), "\\[x\\](y)")


if __name__ == "__main__":
    unittest.main()
