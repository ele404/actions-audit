# How it works

## Pipeline

1. **Find the files.** A repository folder means its `.github/workflows/*.yml` and `*.yaml`; a folder without `.github/workflows` is scanned as is; a file is read directly. With `--github OWNER` the workflows are downloaded through the REST API (below).
2. **Parse the YAML, keeping line numbers.** `yaml.safe_load` throws positions away, so the loader composes the node tree with PyYAML's `SafeLoader` and converts it by hand: every string, mapping and list remembers the line it came from. That is what lets a finding say "line 18" and lets SARIF point GitHub at the right line.
3. **Run the rules** ([rules.md](rules.md)) on each workflow, job and step.
4. **Drop accepted findings**: an `actions-audit: ignore[...]` comment on the reported line, or on a comment-only line just above it.
5. **Report**: terminal summary, plus JSON, Markdown and SARIF files on request.

## YAML details that matter

- **`on:` is a boolean to PyYAML.** YAML 1.1 reads a bare `on` as `true`, so `yaml.safe_load` returns a workflow whose trigger key is `True`. GitHub reads it as the word `on`. The loader keeps every mapping key as the text that was written, so `on`, `yes` and `no` stay strings.
- **Merge keys** (`<<: *defaults`) are applied: keys written by hand win.
- **Custom tags** such as `!!python/object/apply` are rejected. Scalars go through `SafeLoader`, which never builds Python objects, and lists and mappings with a non-standard tag are refused before anything is built.
- **Lines inside `run: |` blocks** are counted from the line after the `|`.

## Untrusted input

When `--github` downloads another organization's workflows, the files are written by someone else. The tool treats them as hostile:

- files over 1 MB are skipped; more than 200,000 YAML nodes (a few lines of nested aliases can expand to millions) or more than 64 levels of nesting stop the parse with an error instead of exhausting memory;
- job names, step names and expressions are printed with control characters made visible (`ESC` becomes `\x1b`), so a step name cannot clear the terminal or hide lines;
- in the Markdown report, `|`, backticks, brackets, `<`, `>` and the rest of Markdown's syntax are escaped, so a step name cannot add links, images or HTML;
- repository and file names returned by the API are checked against GitHub's character rules before they are used to build the next URL.

## Reading from GitHub

`--github OWNER` lists the owner's public repositories (`GET /users/{owner}/repos`, 100 per page, up to `--max-repos`), skips forks and archived repositories unless asked, and reads `.github/workflows` of each through the contents API. Everything stays on the API host given by `GITHUB_API_URL` (default `https://api.github.com`; set it for GitHub Enterprise Server); links inside responses are not followed.

Without a token the API allows 60 requests an hour, which is about 20 repositories with two workflows each (one request to list the folder, one per file). Set `GITHUB_TOKEN` (a fine-grained token with no permissions is enough for public repositories) for 5,000. The token is sent only in the `Authorization` header and never printed or written to a report. A rate limit or a rejected token stops the run with exit code 2; an error on a single repository or file is listed and the run continues, ending with exit code 3 if nothing more serious was found.

## Trusted owners

Unpinned actions and `secrets: inherit` (AA003, AA006) are not reported for:

- the repository's own owner, read from the `origin` remote in `.git/config` (HTTPS and SSH URLs to github.com), or the account given to `--github`;
- every owner passed with `--trust-owner` (case does not matter).

An owner who can change your actions can already change your workflows, so pinning their actions does not protect you from them.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (default `high`) |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Nothing could be analysed: no workflow files, a path that does not exist, GitHub unreachable or rate limited, a report that cannot be written |
| 3 | No finding at or above `--fail-on`, but some files could not be read or parsed: the result is incomplete |

`--min-severity` hides findings below a level (default `low`, so `info` is hidden); hidden findings never affect the exit code.

## SARIF and GitHub code scanning

`--sarif FILE` writes SARIF 2.1.0. Upload it with `github/codeql-action/upload-sarif` (the job needs `security-events: write`) and the findings appear under **Security → Code scanning**, with the line highlighted in the workflow file. GitHub reads the severity from each rule, so every rule carries the highest severity it can produce; the level of the single result (`error`, `warning`, `note`) follows the severity of that finding. Run the tool from the repository root, so the paths in the SARIF file match the repository. The CI of this repository does exactly this on its own workflows, and skips the upload while the repository is private: code scanning is free only on public repositories.

## What the rules cannot see

The analysis is static and per file. It does not follow composite actions (`action.yml`) or the inside of reusable workflows in other repositories, does not know whether the repository is public, and cannot tell whether a step really executes the code it checked out. It reports patterns that are dangerous; deciding whether a specific one is exploitable is the human part.
