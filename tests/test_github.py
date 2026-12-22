"""Lettura da GitHub contro un server locale che imita l'API REST: niente rete."""

import base64
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlparse

from actions_audit.cli import main
from actions_audit.github import Client, GitHubError, owner_workflows

OWN_ACTION = ('on: push\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n'
              '      - uses: Acme/tool@v1\n      - uses: someone/else@v1\n')
VULNERABLE = 'on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "${{ github.event.issue.body }}"\n'


class FakeGitHub(BaseHTTPRequestHandler):
    """Repo: app (2 workflow), lib (nessuna cartella), old (archiviato), copy (fork),
    ../evil (nome non valido). Su richiesta: limite di richieste o errori."""

    state = {}

    def log_message(self, *args):
        pass

    def send_json(self, data, status=200, headers=None):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        st = self.state
        st.setdefault("auth", []).append(self.headers.get("Authorization"))
        st.setdefault("paths", []).append(self.path)
        url = urlparse(self.path)
        if st.get("rate_limited") or (st.get("rate_limited_later") and url.path.startswith("/repos/")):
            return self.send_json({"message": "API rate limit exceeded"}, 403, {"X-RateLimit-Remaining": "0"})
        if url.path == "/users/acme/repos":
            page = int(parse_qs(url.query)["page"][0])
            if st.get("many"):
                start = (page - 1) * 100
                return self.send_json([{"name": f"r{i}"} for i in range(start, min(start + 100, 150))])
            repos = [{"name": "app"}, {"name": "lib"}, {"name": "old", "archived": True},
                     {"name": "copy", "fork": True}, {"name": "../evil"}, "junk"]
            return self.send_json(repos if page == 1 else [])
        if url.path == "/users/ghost/repos":
            return self.send_json({"message": "Not Found"}, 404)
        if url.path == "/repos/acme/app/contents/.github/workflows":
            return self.send_json([
                {"name": "triage.yml", "type": "file", "size": 100},
                {"name": "README.md", "type": "file"},
                {"name": "../../x.yml", "type": "file"},
                {"name": "sub", "type": "dir"},
                {"name": "huge.yml", "type": "file", "size": 5_000_000},
                {"name": "broken.yml", "type": "file", "size": 10},
            ])
        if url.path == "/repos/acme/app/contents/.github/workflows/triage.yml":
            text = OWN_ACTION if st.get("own_action") else VULNERABLE
            return self.send_json({"content": base64.b64encode(text.encode()).decode()})
        if url.path == "/repos/acme/app/contents/.github/workflows/broken.yml":
            return self.send_json({"message": "boom"}, 500)
        if url.path.startswith("/repos/acme/old") or url.path.startswith("/repos/acme/copy"):
            st.setdefault("unexpected", []).append(url.path)
        return self.send_json({"message": "Not Found"}, 404)


class GitHubTests(unittest.TestCase):
    def setUp(self):
        FakeGitHub.state = {}
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.api = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self._tmp.cleanup()
        self.server.shutdown()
        self.server.server_close()

    def test_reads_workflows_and_skips_the_rest(self):
        workflows, problems = owner_workflows("acme", Client(api_url=self.api))
        self.assertEqual([p for p, _ in workflows], ["acme/app/.github/workflows/triage.yml"])
        self.assertIn("issue.body", workflows[0][1])
        self.assertTrue(any("huge.yml" in p and "larger" in p for p in problems))
        self.assertTrue(any("broken.yml" in p and "500" in p for p in problems))
        self.assertNotIn("unexpected", FakeGitHub.state)                 # fork e archiviati saltati
        self.assertFalse(any("evil" in p or "x.yml" in p for p in FakeGitHub.state["paths"]))

    def test_token_is_sent_and_never_shown(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "not-a-real-token", "GITHUB_API_URL": self.api}):
            code = main(["--github", "acme"], out=out, err=err)
        self.assertEqual(code, 1)                      # issue.body su "issues" -> high
        self.assertIn("Bearer not-a-real-token", FakeGitHub.state["auth"])
        self.assertNotIn("not-a-real-token", out.getvalue() + err.getvalue())
        self.assertIn("acme/app/.github/workflows/triage.yml", out.getvalue())

    def test_owner_is_trusted_in_github_mode(self):
        FakeGitHub.state["own_action"] = True
        out_json = os.path.join(self.tmp, "r.json")
        with mock.patch.dict(os.environ, {"GITHUB_API_URL": self.api}):
            main(["--github", "acme", "-o", out_json, "--fail-on", "none"], out=io.StringIO(), err=io.StringIO())
        with open(out_json, encoding="utf-8") as handle:
            evidence = [f["evidence"] for f in json.load(handle)["findings"] if f["rule"] == "AA003"]
        self.assertEqual(evidence, ["someone/else@v1"])

    def test_no_token_means_no_header(self):
        with mock.patch.dict(os.environ, {"GITHUB_API_URL": self.api}, clear=False):
            os.environ.pop("GITHUB_TOKEN", None)
            main(["--github", "acme"], out=io.StringIO(), err=io.StringIO())
        self.assertEqual(set(FakeGitHub.state["auth"]), {None})

    def test_rate_limit_stops_with_exit_2(self):
        FakeGitHub.state["rate_limited"] = True
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_API_URL": self.api}):
            code = main(["--github", "acme"], out=io.StringIO(), err=err)
        self.assertEqual(code, 2)
        self.assertIn("rate limit", err.getvalue())

    def test_rate_limit_in_the_middle_also_stops(self):
        # il limite arriva dopo l'elenco dei repo: continuare repo per repo sarebbe inutile
        FakeGitHub.state["rate_limited_later"] = True
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_API_URL": self.api}):
            code = main(["--github", "acme"], out=io.StringIO(), err=err)
        self.assertEqual(code, 2)
        self.assertIn("rate limit", err.getvalue())
        repo_calls = [p for p in FakeGitHub.state["paths"] if p.startswith("/repos/")]
        self.assertEqual(len(repo_calls), 1)

    def test_unknown_owner(self):
        with self.assertRaises(GitHubError) as ctx:
            owner_workflows("ghost", Client(api_url=self.api))
        self.assertIn("not found", str(ctx.exception))

    def test_invalid_owner_name_is_refused_without_requests(self):
        for owner in ["../etc", "a b", "", "x" * 40, "-bad"]:
            with self.subTest(owner=owner):
                with self.assertRaises(GitHubError):
                    owner_workflows(owner, Client(api_url=self.api))
        self.assertEqual(FakeGitHub.state.get("paths"), None)

    def test_pagination_and_max_repos(self):
        FakeGitHub.state["many"] = True
        owner_workflows("acme", Client(api_url=self.api), max_repos=150)
        pages = [p for p in FakeGitHub.state["paths"] if p.startswith("/users/acme/repos")]
        self.assertEqual(len(pages), 2)
        FakeGitHub.state["paths"] = []
        owner_workflows("acme", Client(api_url=self.api), max_repos=5)
        listed = [p for p in FakeGitHub.state["paths"] if p.endswith("/contents/.github/workflows")]
        self.assertEqual(len(listed), 5)

    def test_unreachable_api(self):
        client = Client(api_url="http://127.0.0.1:9", timeout=2)
        with self.assertRaises(GitHubError) as ctx:
            owner_workflows("acme", client)
        self.assertIn("cannot reach", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
