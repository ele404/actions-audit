"""Riga di comando: cosa analizzare, quali report scrivere, con che codice uscire.

Codici di uscita (gli stessi di aws-security-audit):
  0  nessun finding alla gravita' di --fail-on o sopra
  1  almeno un finding a quella gravita' o sopra
  2  errore che impedisce l'analisi (niente workflow trovati, GitHub irraggiungibile...)
  3  nessun finding grave, ma qualche file non si e' potuto leggere: risultato incompleto
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

from . import __version__
from .github import Client, GitHubError, owner_workflows
from .loader import Map, WorkflowError, load_yaml
from .model import RANK, SEVERITIES, at_least
from .report import print_summary, term_safe, to_json, to_markdown, to_sarif
from .rules import audit


def build_parser():
    parser = argparse.ArgumentParser(
        prog="actions-audit",
        description="Find exploitable patterns in GitHub Actions workflows "
                    "(script injection, pwn requests, unpinned actions, broad token permissions).")
    parser.add_argument("paths", nargs="*",
                        help="repository folders, workflow folders or workflow files (default: .)")
    parser.add_argument("--github", metavar="OWNER",
                        help="scan the public repositories of a GitHub user or organization "
                             "(token from GITHUB_TOKEN, optional)")
    parser.add_argument("--max-repos", type=int, default=100,
                        help="with --github, stop after this many repositories (default: 100)")
    parser.add_argument("--include-forks", action="store_true", help="with --github, scan forks too")
    parser.add_argument("--include-archived", action="store_true",
                        help="with --github, scan archived repositories too")
    parser.add_argument("--trust-owner", action="append", default=[], metavar="OWNER",
                        help="do not report unpinned actions or 'secrets: inherit' for this owner "
                             "(repeatable; for example your own account)")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="low",
                        help="hide findings below this severity (default: low)")
    parser.add_argument("--fail-on", choices=SEVERITIES + ["none"], default="high",
                        help="exit with code 1 if a finding has this severity or higher "
                             "(default: high; 'none' never fails)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the findings as JSON")
    parser.add_argument("--markdown", metavar="FILE", help="write a Markdown report")
    parser.add_argument("--sarif", metavar="FILE",
                        help="write SARIF 2.1.0, for GitHub code scanning")
    parser.add_argument("--version", action="version", version=f"actions-audit {__version__}")
    return parser


def find_workflows(path):
    """Una cartella di repo, una cartella di workflow o un file -> elenco di file YAML."""
    path = Path(path)
    if path.is_file():
        return [path]
    if not path.is_dir():
        raise FileNotFoundError(f"{path}: no such file or folder")
    folder = path / ".github" / "workflows"
    if not folder.is_dir():
        folder = path
    return sorted(f for f in folder.iterdir() if f.is_file() and f.suffix in (".yml", ".yaml"))


def display_path(path):
    """Percorso relativo alla cartella corrente quando si puo': e' quello che vuole il SARIF."""
    try:
        return Path(os.path.relpath(path)).as_posix()
    except ValueError:                     # Windows, dischi diversi
        return Path(path).as_posix()


GITHUB_REMOTE = re.compile(r"url\s*=\s*(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
                           r"([A-Za-z0-9-]+)/")
SUPPRESS = re.compile(r"actions-audit:\s*ignore(?:\[([A-Za-z0-9 ,]+)\])?")


def repo_owner(path):
    """Proprietario del repo su GitHub, letto dal remote "origin" in .git/config.
    Le action e i workflow dello stesso proprietario sono considerati fidati."""
    folder = Path(path).resolve().parent
    for candidate in [folder, *folder.parents]:
        config = candidate / ".git" / "config"
        if config.is_file():
            try:
                text = config.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
            section = text.split('[remote "origin"]', 1)
            match = GITHUB_REMOTE.search(section[1] if len(section) == 2 else text)
            return match.group(1).lower() if match else None
    return None


def suppressed(finding, lines):
    """Il finding e' stato accettato con un commento "# actions-audit: ignore[AA003]"
    in fondo alla sua riga o su una riga di solo commento subito sopra?"""
    for number in (finding.line, finding.line - 1):
        if 1 <= number <= len(lines):
            text = lines[number - 1]
            if number != finding.line and not text.strip().startswith("#"):
                continue                    # il commento in fondo a un'altra riga vale per quella
            match = SUPPRESS.search(text)
            if match and (match.group(1) is None
                          or finding.rule in {r.strip().upper() for r in match.group(1).split(",")}):
                return True
    return False


def scan(sources, trusted_owners):
    """sources: lista di (percorso da mostrare, testo, proprietario del repo o None).
    Restituisce finding, errori, file analizzati e finding soppressi da commenti."""
    findings, errors, scanned, muted = [], [], 0, 0
    for display, text, owner in sources:
        try:
            data = load_yaml(text)
        except WorkflowError as exc:
            errors.append(f"{display}: {exc}")
            continue
        if not isinstance(data, Map) or "jobs" not in data:
            errors.append(f"{display}: not a workflow (no jobs)")
            continue
        scanned += 1
        trusted = list(trusted_owners) + ([owner] if owner else [])
        lines = text.splitlines()
        for finding in audit(display, data, trusted):
            if suppressed(finding, lines):
                muted += 1
            else:
                findings.append(finding)
    return findings, errors, scanned, muted


def write_file(path, content, err):
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return True
    except OSError as exc:
        print(f"Error: cannot write {path}: {exc.strerror or exc}", file=err)
        return False


def main(argv=None, out=None, err=None):
    out = out or sys.stdout
    err = err or sys.stderr
    args = build_parser().parse_args(argv)
    if args.max_repos < 1:
        print("Error: --max-repos must be at least 1", file=err)
        return 2

    sources, errors = [], []
    paths = args.paths or ([] if args.github else ["."])
    for raw in paths:
        try:
            files = find_workflows(raw)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=err)
            return 2
        for file in files:
            try:
                sources.append((display_path(file), file.read_text(encoding="utf-8"), repo_owner(file)))
            except (OSError, UnicodeDecodeError) as exc:
                errors.append(f"{display_path(file)}: cannot read ({exc.__class__.__name__})")

    if args.github:
        client = Client(token=os.environ.get("GITHUB_TOKEN") or None)
        try:
            remote, problems = owner_workflows(args.github, client, args.max_repos,
                                               args.include_forks, args.include_archived)
        except GitHubError as exc:
            print(f"Error: {exc}", file=err)
            return 2
        sources.extend((path, text, args.github.lower()) for path, text in remote)
        errors.extend(problems)

    if not sources and not errors:
        where = f"the public repositories of {args.github}" if args.github else ", ".join(paths)
        print(f"Error: no workflow files found in {term_safe(where)}", file=err)
        return 2

    findings, scan_errors, scanned, muted = scan(sources, args.trust_owner)
    shown = [f for f in findings if at_least(f.severity, args.min_severity)]
    result = {"scanned": scanned, "errors": errors + scan_errors, "findings": shown,
              "suppressed": muted}

    print_summary(result, out)
    ok = True
    if args.output:
        ok &= write_file(args.output, json.dumps(to_json(result), indent=2) + "\n", err)
    if args.markdown:
        ok &= write_file(args.markdown, to_markdown(result), err)
    if args.sarif:
        ok &= write_file(args.sarif, json.dumps(to_sarif(result), indent=2) + "\n", err)
    if not ok:
        return 2

    if args.fail_on != "none" and any(RANK[f.severity] >= RANK[args.fail_on] for f in shown):
        return 1
    return 3 if result["errors"] else 0
