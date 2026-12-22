# actions-audit

Static analysis of GitHub Actions workflows: finds the patterns that let a stranger run code in your CI or steal its secrets, and says how to fix each one.

CI/CD pipelines have become a favourite way into software projects. In December 2024 a branch name pasted into a shell command let an attacker publish malicious releases of the Ultralytics library from its own pipeline; in March 2025 the moved tags of `tj-actions/changed-files` leaked secrets from thousands of builds. I wrote this tool to understand how those attacks work and to check my own repositories. It is a learning project: [zizmor](https://github.com/zizmorcore/zizmor) and [OpenSSF Scorecard](https://github.com/ossf/scorecard) cover more ground.

## What it checks

| Rule | Finds | Severity |
|---|---|---|
| AA001 | A `pull_request_target`, `workflow_run` or `issue_comment` workflow checks out the pull request's code ("pwn request") | critical |
| AA002 | Issue titles, comments, branch names and other attacker-controlled text expanded inside `run:` or `github-script` (script injection), including through `env:` | high / medium / low |
| AA003 | Actions, reusable workflows and container images referenced by a tag instead of a commit SHA or digest | medium / low |
| AA004 | `permissions: write-all`, or no `permissions` declared | high / medium / low |
| AA005 | Self-hosted runners on workflows triggered by pull requests | high |
| AA006 | `secrets: inherit` towards a workflow in another owner's repository | medium |
| AA007 | The checkout token left in `.git/config` and the workspace uploaded as an artifact | high |
| AA008 | `ACTIONS_ALLOW_UNSECURE_COMMANDS` turned back on | high |
| AA009 | A `workflow_run` workflow downloading artifacts from the run that triggered it | medium |
| AA010 | Privileged triggers, as a reminder (hidden by default) | info |

Each rule is explained in [docs/rules.md](docs/rules.md): why it is dangerous, a vulnerable example, the fix, and what the rule cannot see.

Other features:

- reports the exact line of each finding, also inside `run: |` blocks;
- reads local repositories, or all the public repositories of a GitHub user or organization (`--github`);
- writes JSON, Markdown and SARIF; SARIF uploaded to GitHub shows the findings in the Security tab;
- trusts actions from the repository's own owner automatically (read from the git remote), and accepts findings marked with an `# actions-audit: ignore[AA003]` comment;
- exit codes made for CI: fail on the severity you choose.

## Requirements

- Python 3.9 or newer (CI runs 3.9 and 3.13)
- PyYAML

```
git clone https://github.com/ele404/actions-audit.git
cd actions-audit
pip install -r requirements.txt
```

## Usage

```
python -m actions_audit                          # workflows of the current repository
python -m actions_audit ~/projects/my-repo       # another repository
python -m actions_audit --github my-org          # public repositories of an account
python -m actions_audit --sarif results.sarif --markdown report.md -o report.json
```

Main options:

| Option | Meaning |
|---|---|
| `--fail-on LEVEL` | exit with code 1 if a finding is at this severity or above (default `high`, `none` never fails) |
| `--min-severity LEVEL` | hide findings below this level (default `low`) |
| `--trust-owner OWNER` | do not report unpinned actions from this owner (repeatable) |
| `--github OWNER` | scan a GitHub account; `GITHUB_TOKEN` raises the API limit from 60 to 5,000 requests an hour |
| `--max-repos N`, `--include-forks`, `--include-archived` | limits for `--github` |

Exit codes: 0 clean, 1 findings at `--fail-on` or above, 2 nothing could be analysed, 3 some files could not be read (incomplete result). Details in [docs/how-it-works.md](docs/how-it-works.md).

### In a workflow

```yaml
      - run: pip install -r requirements.txt   # from a checkout of actions-audit
      - run: python -m actions_audit --fail-on high --sarif actions-audit.sarif
      - uses: github/codeql-action/upload-sarif@<commit SHA>  # needs security-events: write
        if: always()
        with:
          sarif_file: actions-audit.sarif
```

This repository's own [CI](.github/workflows/ci.yml) runs the tool on itself and uploads the result.

## Example

[examples/vulnerable](examples/vulnerable/.github/workflows) holds four workflows written to be insecure, one pattern per rule; [examples/fixed](examples/fixed/.github/workflows) holds the same workflows corrected, which produce no findings. Output for one of them:

```
$ python -m actions_audit examples/vulnerable/.github/workflows/format-pr.yml
Scanned 1 workflow file(s).

examples/vulnerable/.github/workflows/format-pr.yml
  CRITICAL AA001 line 14   format / actions/checkout@v4
           The workflow runs on pull_request_target (with secrets and a write token) and checks out the pull request's own code. If a later step builds, installs or tests it, or runs a tool that reads its configuration, the attacker's code runs with those privileges (a "pwn request").
  HIGH     AA005 line 12   format
           Job 'format' runs on a self-hosted runner and the workflow runs on pull_request_target. On a public repository a pull request from a fork can run its code on that machine; GitHub advises never using self-hosted runners with public repositories.
  HIGH     AA002 line 18   format / Show branch
           github.head_ref is text that anyone can write, and it is pasted into the shell script before it runs: it can inject commands. Pass it through an environment variable: env: HEAD_REF: ${{ github.head_ref }}, then "$HEAD_REF".
  MEDIUM   AA004 line 10
           No permissions declared for: format. The GITHUB_TOKEN then gets the repository default, which is read/write on many repositories and organizations. Declare `permissions: contents: read` at the top and widen it per job only where needed.
  LOW      AA003 line 14   format / actions/checkout@v4
           actions/checkout@v4 (an action published by GitHub) is referenced by a tag or branch, which its maintainers (or an attacker with their credentials) can move to different code. Pin the full commit SHA and keep the version in a comment.

1 critical, 2 high, 1 medium, 1 low
```

The reports for all four files are in [examples/report.md](examples/report.md) and [examples/report.sarif](examples/report.sarif).

## Tests

```
python -m unittest discover -v
```

The tests cover each rule with vulnerable and safe workflows, the YAML corner cases (`on:` read as a boolean, merge keys, alias bombs, Python tags), the escaping of hostile step names in every output, the SARIF structure, the exit codes, and `--github` against a local fake of the GitHub API, so they need no network. The examples above are a test too: the vulnerable files must give exactly the expected findings and the fixed ones none.

Beyond the tests, I ran the tool on the workflows of eleven large open-source projects (CPython, Node.js, React, PyTorch, Grafana, Home Assistant, VS Code and others, about 530 files): no crashes or parse errors, and the false positives it showed (artifacts downloaded within the same run) were fixed in the rules.

## Layout

```
actions_audit/
  cli.py           options, file discovery, suppression comments, exit codes
  loader.py        YAML with line numbers, limits for hostile files
  expressions.py   ${{ }} expressions and the list of untrusted fields
  rules.py         AA001-AA010
  report.py        terminal, JSON, Markdown, SARIF
  github.py        reading workflows through the GitHub REST API
docs/              rules, how it works, responsible use
examples/          vulnerable and fixed workflows, sample reports
tests/
```

## Limitations

- Static and per file: composite actions and the inside of reusable workflows from other repositories are not analysed.
- It reports dangerous patterns, not proven exploits: whether a checked-out pull request is really executed, or whether a repository is public, needs a person to check.
- The list of untrusted fields follows GitHub's documentation; a value that reaches a script through a step output (`steps.x.outputs.y`) is not tracked.

## Responsible use

The tool only reads, but what it finds in other people's repositories can be a real vulnerability. Scan your own repositories, or others' only with permission, and report anything serious privately instead of testing it. See [docs/responsible-use.md](docs/responsible-use.md). Built for study; the author takes no responsibility for misuse.

## License

MIT, see [LICENSE](LICENSE). Provided as is, without warranty.
