import contextlib
import io
import json
import os
import tempfile
import textwrap
import unittest

from actions_audit.cli import main

VULNERABLE = textwrap.dedent("""\
    on: issues
    jobs:
      triage:
        runs-on: ubuntu-latest
        steps:
          - run: echo "${{ github.event.issue.title }}"
    """)
CLEAN = textwrap.dedent("""\
    on: push
    permissions:
      contents: read
    jobs:
      test:
        runs-on: ubuntu-latest
        steps:
          - run: make test
    """)
ONLY_LOW = textwrap.dedent("""\
    on: push
    permissions: {}
    jobs:
      test:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v5
    """)


def make_repo(folder, files):
    wf = os.path.join(folder, ".github", "workflows")
    os.makedirs(wf, exist_ok=True)
    for name, content in files.items():
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(os.path.join(wf, name), mode) as handle:
            handle.write(content)
    return folder


class CliTests(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = main(argv, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def test_vulnerable_repo_exits_1_and_writes_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"triage.yml": VULNERABLE})
            paths = {k: os.path.join(folder, f"r.{k}") for k in ("json", "md", "sarif")}
            code, out, _ = self.run_main([folder, "-o", paths["json"], "--markdown", paths["md"],
                                          "--sarif", paths["sarif"]])
            self.assertEqual(code, 1)
            self.assertIn("AA002", out)
            with open(paths["json"], encoding="utf-8") as handle:
                data = json.load(handle)
            self.assertEqual(data["scanned"], 1)
            self.assertTrue(any(f["rule"] == "AA002" for f in data["findings"]))
            with open(paths["sarif"], encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["version"], "2.1.0")
            with open(paths["md"], encoding="utf-8") as handle:
                self.assertIn("| high | AA002 |", handle.read())

    def test_clean_repo_exits_0(self):
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"ci.yml": CLEAN})
            code, out, _ = self.run_main([folder])
            self.assertEqual(code, 0)
            self.assertIn("No findings", out)

    def test_fail_on_levels(self):
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"triage.yml": VULNERABLE})
            self.assertEqual(self.run_main([folder, "--fail-on", "none"])[0], 0)
            self.assertEqual(self.run_main([folder, "--fail-on", "critical"])[0], 0)
            self.assertEqual(self.run_main([folder, "--fail-on", "medium"])[0], 1)

    def test_min_severity_hides_findings(self):
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"ci.yml": ONLY_LOW})
            code, out, _ = self.run_main([folder, "--min-severity", "medium", "--fail-on", "low"])
            self.assertEqual(code, 0)
            self.assertNotIn("AA003", out)
            code, out, _ = self.run_main([folder, "--fail-on", "low"])
            self.assertEqual(code, 1)
            self.assertIn("AA003", out)

    def test_unreadable_files_exit_3(self):
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"ci.yml": CLEAN, "broken.yml": "jobs: [\n", "notes.yaml": "a: 1\n",
                               "latin1.yml": "name: caf\xe9\n".encode("latin-1")})
            code, out, _ = self.run_main([folder])
            self.assertEqual(code, 3)
            self.assertIn("broken.yml: invalid YAML", out)
            self.assertIn("notes.yaml: not a workflow", out)
            self.assertIn("latin1.yml: cannot read", out)
            self.assertIn("Scanned 1 workflow", out)

    def test_findings_win_over_unreadable_files(self):
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"triage.yml": VULNERABLE, "broken.yml": "jobs: [\n"})
            self.assertEqual(self.run_main([folder])[0], 1)

    def test_accepts_workflow_folder_and_single_file(self):
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"triage.yml": VULNERABLE, "ci.yml": CLEAN})
            wf = os.path.join(folder, ".github", "workflows")
            self.assertIn("Scanned 2", self.run_main([wf])[1])
            self.assertIn("Scanned 1", self.run_main([os.path.join(wf, "ci.yml")])[1])

    def test_default_is_current_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"triage.yml": VULNERABLE})
            old = os.getcwd()
            os.chdir(folder)
            try:
                code, out, _ = self.run_main([])
            finally:
                os.chdir(old)
            self.assertEqual(code, 1)
            self.assertIn(".github/workflows/triage.yml", out)

    def test_missing_path_and_empty_folder_exit_2(self):
        code, _, err = self.run_main(["/nonexistent/actions-audit-test"])
        self.assertEqual(code, 2)
        self.assertIn("no such file", err)
        with tempfile.TemporaryDirectory() as folder:
            code, _, err = self.run_main([folder])
            self.assertEqual(code, 2)
            self.assertIn("no workflow files found", err)

    def test_unwritable_output_exits_2(self):
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"ci.yml": CLEAN})
            code, _, err = self.run_main([folder, "--sarif", os.path.join(folder, "no", "x.sarif")])
            self.assertEqual(code, 2)
            self.assertIn("cannot write", err)

    def test_ignore_comments(self):
        wf = textwrap.dedent("""\
            on: issues
            permissions: {}
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  # actions-audit: ignore[AA003] tool interno, fissato dal team
                  - uses: someone/tool@v1
                  - uses: other/tool@v1  # actions-audit: ignore
                  - uses: third/tool@v1  # actions-audit: ignore[AA002]
            """)
        with tempfile.TemporaryDirectory() as folder:
            make_repo(folder, {"ci.yml": wf})
            out_json = os.path.join(folder, "r.json")
            code, out, _ = self.run_main([folder, "-o", out_json, "--fail-on", "none"])
            with open(out_json, encoding="utf-8") as handle:
                data = json.load(handle)
        self.assertEqual(code, 0)
        self.assertEqual(data["suppressed"], 2)
        self.assertEqual([f["evidence"] for f in data["findings"]], ["third/tool@v1"])
        self.assertIn("2 finding(s) accepted", out)

    def test_owner_from_git_remote_is_trusted(self):
        wf = textwrap.dedent("""\
            on: push
            permissions: {}
            jobs:
              call:
                uses: MyOrg/shared/.github/workflows/ci.yml@main
                secrets: inherit
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: myorg/tool@v1
                  - uses: other/tool@v1
            """)
        for remote in ["https://github.com/myorg/app.git", "git@github.com:MyOrg/app.git"]:
            with self.subTest(remote=remote), tempfile.TemporaryDirectory() as folder:
                make_repo(folder, {"ci.yml": wf})
                os.makedirs(os.path.join(folder, ".git"))
                with open(os.path.join(folder, ".git", "config"), "w") as handle:
                    handle.write(f'[core]\n\tbare = false\n[remote "origin"]\n\turl = {remote}\n')
                out_json = os.path.join(folder, "r.json")
                self.run_main([folder, "-o", out_json])
                with open(out_json, encoding="utf-8") as handle:
                    rules = [(f["rule"], f["evidence"]) for f in json.load(handle)["findings"]]
                self.assertEqual(rules, [("AA003", "other/tool@v1")])

    def test_bad_max_repos(self):
        self.assertEqual(self.run_main(["--github", "someone", "--max-repos", "0"])[0], 2)

    def test_version(self):
        printed = io.StringIO()
        with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stdout(printed):
            main(["--version"], out=io.StringIO(), err=io.StringIO())
        self.assertEqual(ctx.exception.code, 0)
        self.assertRegex(printed.getvalue(), r"^actions-audit \d+\.\d+\.\d+")


if __name__ == "__main__":
    unittest.main()
