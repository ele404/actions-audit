"""Gli esempi del README: i workflow vulnerabili danno esattamente questi finding,
le loro versioni corrette nessuno. Se una regola cambia comportamento, qui si vede."""

import unittest
from pathlib import Path

from actions_audit.cli import find_workflows, scan

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

EXPECTED = {
    ("comment-results.yml", "AA002", "high", 22), ("comment-results.yml", "AA003", "low", 16),
    ("comment-results.yml", "AA009", "medium", 16), ("comment-results.yml", "AA010", "info", 5),
    ("format-pr.yml", "AA001", "critical", 14), ("format-pr.yml", "AA002", "high", 18),
    ("format-pr.yml", "AA003", "low", 14), ("format-pr.yml", "AA004", "medium", 10),
    ("format-pr.yml", "AA005", "high", 12), ("format-pr.yml", "AA010", "info", 7),
    ("release.yml", "AA003", "low", 17), ("release.yml", "AA003", "low", 19),
    ("release.yml", "AA003", "medium", 23), ("release.yml", "AA003", "medium", 27),
    ("release.yml", "AA004", "low", 11), ("release.yml", "AA006", "medium", 28),
    ("release.yml", "AA007", "high", 19), ("release.yml", "AA008", "high", 9),
    ("triage.yml", "AA002", "high", 21), ("triage.yml", "AA002", "high", 26),
    ("triage.yml", "AA003", "low", 23), ("triage.yml", "AA003", "medium", 28),
    ("triage.yml", "AA004", "high", 10),
}


def run(folder):
    sources = [(f.name, f.read_text(encoding="utf-8"), None) for f in find_workflows(folder)]
    return scan(sources, [])


class ExampleTests(unittest.TestCase):
    def test_vulnerable_examples(self):
        findings, errors, scanned, muted = run(EXAMPLES / "vulnerable")
        self.assertEqual(errors, [])
        self.assertEqual(scanned, 4)
        self.assertEqual({(f.file, f.rule, f.severity, f.line) for f in findings}, EXPECTED)
        self.assertEqual(len(findings), len(EXPECTED))
        # ogni regola compare almeno una volta negli esempi
        self.assertEqual({f.rule for f in findings}, {f"AA{n:03d}" for n in range(1, 11)})

    def test_fixed_examples(self):
        findings, errors, scanned, muted = run(EXAMPLES / "fixed")
        self.assertEqual(errors, [])
        self.assertEqual(scanned, 4)
        self.assertEqual([(f.file, f.rule) for f in findings if f.severity != "info"], [])
        self.assertEqual(muted, 1)            # l'AA009 accettato con un commento

    def test_each_vulnerable_file_has_a_fixed_twin(self):
        vulnerable = sorted(p.name for p in find_workflows(EXAMPLES / "vulnerable"))
        fixed = sorted(p.name for p in find_workflows(EXAMPLES / "fixed"))
        self.assertEqual(vulnerable, fixed)


if __name__ == "__main__":
    unittest.main()
