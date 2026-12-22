import unittest

from actions_audit.loader import load_yaml
from actions_audit.rules import parse_uses, triggers_of
from tests.helpers import findings, rules_of

SHA = "8e5e7e5ab8b370d6c329ec480221332ada57f0ab"


class TriggerTests(unittest.TestCase):
    def test_trigger_forms(self):
        self.assertEqual(triggers_of(load_yaml("on: push\njobs: {}")), {"push"})
        self.assertEqual(triggers_of(load_yaml("on: [push, issues]\njobs: {}")), {"push", "issues"})
        self.assertEqual(triggers_of(load_yaml("on:\n  issues:\n    types: [opened]\njobs: {}")), {"issues"})
        self.assertEqual(triggers_of(load_yaml("jobs: {}")), set())

    def test_parse_uses(self):
        self.assertEqual(parse_uses("./.github/actions/x")["kind"], "local")
        self.assertTrue(parse_uses(f"actions/checkout@{SHA}")["pinned"])
        self.assertFalse(parse_uses("actions/checkout@v5")["pinned"])
        self.assertEqual(parse_uses("owner/repo/sub/dir@main")["name"], "owner/repo")
        self.assertTrue(parse_uses("docker://alpine@sha256:" + "a" * 64)["pinned"])
        self.assertFalse(parse_uses("docker://alpine:3.20")["pinned"])


class UntrustedCheckoutTests(unittest.TestCase):
    PWN = """
        on: pull_request_target
        permissions: {}
        jobs:
          test:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@%s
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
              - run: make test
        """ % SHA

    def test_pwn_request(self):
        found = rules_of(self.PWN, "AA001")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "critical")
        self.assertEqual(found[0].line, 8)

    def test_head_repository_checkout(self):
        wf = """
            on: pull_request_target
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v5
                    with:
                      repository: ${{ github.event.pull_request.head.repo.full_name }}
            """
        self.assertEqual(len(rules_of(wf, "AA001")), 1)

    def test_issue_comment_bot_checkout(self):
        wf = """
            on: issue_comment
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v5
                    with:
                      ref: refs/pull/${{ github.event.issue.number }}/head
            """
        self.assertEqual(len(rules_of(wf, "AA001")), 1)

    def test_checkout_by_script(self):
        wf = """
            on: pull_request_target
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - run: |
                      echo start
                      gh pr checkout ${{ github.event.pull_request.number }}
            """
        found = rules_of(wf, "AA001")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 9)

    def test_base_branch_checkout_is_fine(self):
        wf = """
            on: pull_request_target
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v5
                  - run: git checkout ${{ github.event.pull_request.base.ref }}
            """
        self.assertEqual(rules_of(wf, "AA001"), [])

    def test_plain_pull_request_is_not_pwn_request(self):
        wf = self.PWN.replace("pull_request_target", "pull_request")
        self.assertEqual(rules_of(wf, "AA001"), [])


class ScriptInjectionTests(unittest.TestCase):
    def test_issue_title_in_run_is_high(self):
        wf = """
            on: issues
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - name: Echo
                    run: echo "${{ github.event.issue.title }}"
            """
        found = rules_of(wf, "AA002")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertEqual(found[0].step, "Echo")
        self.assertEqual(found[0].line, 8)

    def test_pull_request_trigger_is_medium(self):
        wf = """
            on: pull_request
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - run: echo "${{ github.head_ref }}"
            """
        self.assertEqual(rules_of(wf, "AA002")[0].severity, "medium")

    def test_env_variable_is_the_fix(self):
        wf = """
            on: issues
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - env:
                      TITLE: ${{ github.event.issue.title }}
                    run: echo "$TITLE"
            """
        self.assertEqual(rules_of(wf, "AA002"), [])

    def test_env_indirection_is_still_injection(self):
        wf = """
            on: issues
            env:
              TITLE: ${{ github.event.issue.title }}
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - run: echo "${{ env.TITLE }}"
            """
        found = rules_of(wf, "AA002")
        self.assertEqual(len(found), 1)
        self.assertIn("env.TITLE", found[0].message)

    def test_github_script(self):
        wf = """
            on: issue_comment
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/github-script@v7
                    with:
                      script: |
                        const body = `${{ github.event.comment.body }}`
            """
        found = rules_of(wf, "AA002")
        self.assertEqual(len(found), 1)
        self.assertIn("JavaScript", found[0].message)

    def test_inputs_are_low(self):
        wf = """
            on:
              workflow_dispatch:
                inputs:
                  version: {required: true}
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - run: ./release.sh ${{ inputs.version }}
            """
        self.assertEqual(rules_of(wf, "AA002")[0].severity, "low")

    def test_safe_expressions(self):
        wf = """
            on: issues
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - run: echo ${{ github.event.issue.number }} ${{ github.sha }} ${{ secrets.X }}
            """
        self.assertEqual(rules_of(wf, "AA002"), [])

    def test_same_expression_twice_reported_once(self):
        wf = """
            on: issues
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - run: |
                      echo "${{ github.event.issue.body }}"
                      echo "${{ github.event.issue.body }}"
            """
        self.assertEqual(len(rules_of(wf, "AA002")), 1)


class UnpinnedTests(unittest.TestCase):
    def test_third_party_medium_first_party_low(self):
        wf = """
            on: push
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v5
                  - uses: someone/tool@v1
                  - uses: someone/pinned@%s
                  - uses: ./local-action
            """ % SHA
        found = {f.evidence: f.severity for f in rules_of(wf, "AA003")}
        self.assertEqual(found, {"actions/checkout@v5": "low", "someone/tool@v1": "medium"})

    def test_short_sha_is_not_a_pin(self):
        wf = """
            on: push
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: someone/tool@8e5e7e5
            """
        self.assertEqual([f.evidence for f in rules_of(wf, "AA003")], ["someone/tool@8e5e7e5"])

    def test_reusable_workflow_and_docker(self):
        wf = """
            on: push
            jobs:
              call:
                uses: org/shared/.github/workflows/ci.yml@main
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: docker://alpine:3.20
            """
        evidence = sorted(f.evidence for f in rules_of(wf, "AA003"))
        self.assertEqual(evidence, ["docker://alpine:3.20", "org/shared/.github/workflows/ci.yml@main"])

    def test_repeated_action_reported_once(self):
        wf = """
            on: push
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - uses: someone/tool@v1
              b:
                runs-on: ubuntu-latest
                steps:
                  - uses: someone/tool@v1
                  - uses: someone/tool@v1
            """
        found = rules_of(wf, "AA003")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 7)
        self.assertIn("Also used on lines 11, 12.", found[0].message)

    def test_trusted_owner(self):
        wf = """
            on: push
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: Me/tool@v1
            """
        self.assertEqual(rules_of(wf, "AA003", trusted=["me"]), [])


class PermissionTests(unittest.TestCase):
    def test_undeclared(self):
        wf = """
            on: push
            jobs:
              a:
                runs-on: ubuntu-latest
                steps: [{run: "true"}]
              b:
                runs-on: ubuntu-latest
                permissions: {contents: read}
                steps: [{run: "true"}]
            """
        found = rules_of(wf, "AA004")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")
        self.assertIn("a", found[0].message)
        self.assertNotIn(" b", found[0].message.split("for:")[1].split(".")[0])

    def test_undeclared_on_privileged_trigger_is_medium(self):
        wf = """
            on: issue_comment
            jobs:
              a:
                runs-on: ubuntu-latest
                steps: [{run: "true"}]
            """
        self.assertEqual(rules_of(wf, "AA004")[0].severity, "medium")

    def test_top_level_declared(self):
        wf = """
            on: push
            permissions:
              contents: read
            jobs:
              a:
                runs-on: ubuntu-latest
                steps: [{run: "true"}]
            """
        self.assertEqual(rules_of(wf, "AA004"), [])

    def test_write_all(self):
        wf = """
            on: push
            permissions: write-all
            jobs:
              a:
                runs-on: ubuntu-latest
                permissions: write-all
                steps: [{run: "true"}]
            """
        found = rules_of(wf, "AA004")
        self.assertEqual([f.severity for f in found], ["high", "high"])


class SelfHostedTests(unittest.TestCase):
    def test_self_hosted_on_pull_request(self):
        for runs_on in ["self-hosted", "[self-hosted, linux]", "{labels: [self-hosted]}"]:
            wf = """
                on: pull_request
                jobs:
                  a:
                    runs-on: %s
                    steps: [{run: "true"}]
                """ % runs_on
            with self.subTest(runs_on=runs_on):
                self.assertEqual(len(rules_of(wf, "AA005")), 1)

    def test_self_hosted_on_push_only(self):
        wf = """
            on: push
            jobs:
              a:
                runs-on: self-hosted
                steps: [{run: "true"}]
            """
        self.assertEqual(rules_of(wf, "AA005"), [])


class SecretsInheritTests(unittest.TestCase):
    def test_inherit_to_other_repo(self):
        wf = """
            on: push
            jobs:
              call:
                uses: other/shared/.github/workflows/x.yml@%s
                secrets: inherit
            """ % SHA
        self.assertEqual(len(rules_of(wf, "AA006")), 1)

    def test_inherit_to_local_or_trusted(self):
        wf = """
            on: push
            jobs:
              local:
                uses: ./.github/workflows/x.yml
                secrets: inherit
              mine:
                uses: me/shared/.github/workflows/x.yml@%s
                secrets: inherit
            """ % SHA
        self.assertEqual(rules_of(wf, "AA006", trusted=["me"]), [])


class ArtifactCredentialTests(unittest.TestCase):
    TEMPLATE = """
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v5
                %s
              - uses: actions/upload-artifact@%s
                with:
                  path: .
                  %s
        """

    def wf(self, checkout_with="", version="v4", extra=""):
        return self.TEMPLATE % (checkout_with, version, extra)

    def test_old_upload_artifact(self):
        self.assertEqual(len(rules_of(self.wf(version="v3"), "AA007")), 1)

    def test_hidden_files_on(self):
        self.assertEqual(len(rules_of(self.wf(extra="include-hidden-files: true"), "AA007")), 1)

    def test_v4_default_is_fine(self):
        self.assertEqual(rules_of(self.wf(), "AA007"), [])

    def test_persist_credentials_false_is_fine(self):
        wf = self.wf(checkout_with="with: {persist-credentials: false}", version="v3")
        self.assertEqual(rules_of(wf, "AA007"), [])


class UnsecureCommandsTests(unittest.TestCase):
    def test_env_anywhere(self):
        for where in ["top", "step"]:
            env = "env:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n" if where == "top" else ""
            step_env = ("\n        env: {ACTIONS_ALLOW_UNSECURE_COMMANDS: 'true'}" if where == "step" else "")
            wf = env + "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo" + step_env + "\n"
            with self.subTest(where=where):
                self.assertEqual(len(rules_of(wf, "AA008")), 1)

    def test_false_is_fine(self):
        wf = "env:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: false\non: push\njobs: {}\n"
        self.assertEqual(rules_of(wf, "AA008"), [])


class WorkflowRunArtifactTests(unittest.TestCase):
    def test_download_in_workflow_run(self):
        wf = """
            on:
              workflow_run:
                workflows: [CI]
                types: [completed]
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/download-artifact@v4
                    with:
                      run-id: ${{ github.event.workflow_run.id }}
                  - run: gh run download ${{ github.event.workflow_run.id }}
            """
        self.assertEqual(len(rules_of(wf, "AA009")), 2)
        info = rules_of(wf, "AA010")
        self.assertEqual([f.severity for f in info], ["info"])

    def test_same_run_artifact_is_fine(self):
        wf = """
            on: workflow_run
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/download-artifact@v4
                    with:
                      name: build
                  - run: gh run download ${{ github.run_id }}
            """
        self.assertEqual(rules_of(wf, "AA009"), [])

    def test_download_in_normal_workflow(self):
        wf = """
            on: push
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/download-artifact@v4
            """
        self.assertEqual(rules_of(wf, "AA009"), [])


class RobustnessTests(unittest.TestCase):
    def test_odd_shapes_do_not_crash(self):
        for wf in ["on: push\njobs: []\n",
                   "on: push\njobs:\n  a: null\n",
                   "on: push\njobs:\n  a:\n    steps: null\n",
                   "on: push\njobs:\n  a:\n    steps: [null, 1, 'x', {uses: 5}, {run: 5}, {with: 'x'}]\n",
                   "on: 5\njobs:\n  a:\n    runs-on: 5\n    steps: [{uses: '@@@'}, {uses: ''}]\n",
                   "on: push\nenv: [1]\njobs:\n  a:\n    env: 'x'\n    permissions: 7\n    steps: []\n"]:
            with self.subTest(wf=wf):
                findings(wf)

    def test_clean_workflow(self):
        wf = """
            name: CI
            on: [push, pull_request]
            permissions:
              contents: read
            jobs:
              test:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@%s
                    with:
                      persist-credentials: false
                  - run: make test
            """ % SHA
        self.assertEqual(findings(wf), [])


if __name__ == "__main__":
    unittest.main()
