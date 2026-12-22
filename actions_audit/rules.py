"""Le regole. Ogni regola guarda un workflow gia' letto e restituisce dei Finding.

Ogni regola ha un ID stabile (AA001...), usato anche nel SARIF e nella documentazione
(docs/rules.md spiega il perche' di ognuna, con un esempio e la correzione).
"""

import re

from .expressions import (
    env_names,
    expressions,
    input_fields,
    normalize,
    untrusted_fields,
)
from .loader import Map, Seq, expression_line, line_of
from .model import Finding

RULES = {
    "AA001": ("untrusted-checkout", "Untrusted pull request code checked out in a privileged workflow"),
    "AA002": ("script-injection", "Attacker-controlled text expanded inside a script"),
    "AA003": ("unpinned-action", "Action not pinned to a commit SHA"),
    "AA004": ("token-permissions", "GITHUB_TOKEN permissions too broad or not declared"),
    "AA005": ("self-hosted-runner", "Self-hosted runner reachable from pull requests"),
    "AA006": ("secrets-inherit", "All secrets passed to a workflow in another repository"),
    "AA007": ("credentials-in-artifact", "Git credentials can end up in an uploaded artifact"),
    "AA008": ("unsecure-commands", "Deprecated unsafe workflow commands re-enabled"),
    "AA009": ("untrusted-artifact", "Artifact from a possibly untrusted run used in a privileged workflow"),
    "AA010": ("privileged-trigger", "Trigger that runs with secrets on events from outsiders"),
}

# Trigger in cui il workflow gira nel contesto del repo base (segreti e token in scrittura)
# ma su eventi che chiunque puo' generare: aprire una issue, commentare, aprire una PR.
PRIVILEGED = {"pull_request_target", "workflow_run", "issue_comment", "issues",
              "discussion", "discussion_comment"}
# Trigger da cui una PR da un fork puo' far girare codice sul runner.
PR_TRIGGERS = {"pull_request", "pull_request_target", "pull_request_review",
               "pull_request_review_comment", "issue_comment"}

FIRST_PARTY = {"actions", "github"}
SHA = re.compile(r"[0-9a-f]{40}")
USES = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(/[^@]*)?@(.+)$")
# riferimenti al codice della PR (head) o del run che ha scatenato workflow_run
PR_HEAD = re.compile(r"github\.event\.pull_request\.(head\.(sha|ref)|merge_commit_sha)|github\.head_ref"
                     r"|github\.event\.workflow_run\.(head_sha|head_branch)|refs/pull/")
PR_REPO = re.compile(r"github\.event\.(pull_request\.head\.repo|workflow_run\.head_repository)\.full_name")
RUN_CHECKOUT = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+(fetch|checkout|switch|pull)\b[^\n]*")
ROOT_PATHS = {".", "./", "*", "**", "./*", "./**", "${{ github.workspace }}", "${{github.workspace}}"}


def parse_uses(uses):
    """'owner/repo/path@ref' -> dict con kind ('action', 'docker', 'local'), owner, ref."""
    text = str(uses).strip()
    if text.startswith("./") or text.startswith("../"):
        return {"kind": "local"}
    if text.startswith("docker://"):
        return {"kind": "docker", "image": text[len("docker://"):],
                "pinned": "@sha256:" in text}
    match = USES.match(text)
    if not match:
        return {"kind": "unknown"}
    owner, repo, path, ref = match.groups()
    return {"kind": "action", "owner": owner.lower(), "repo": repo.lower(), "ref": ref,
            "name": f"{owner}/{repo}".lower(), "pinned": bool(SHA.fullmatch(ref)),
            "workflow": bool(path and path.startswith("/.github/workflows/"))}


def triggers_of(workflow):
    on = workflow.get("on")
    if isinstance(on, str):
        return {on.strip()}
    if isinstance(on, list):
        return {str(item).strip() for item in on}
    if isinstance(on, dict):
        return {str(key).strip() for key in on}
    return set()


def _mapping(value):
    return value if isinstance(value, Map) else Map()


def _steps(job):
    steps = job.get("steps")
    return [s for s in steps if isinstance(s, Map)] if isinstance(steps, Seq) else []


def step_label(step, index):
    for key in ("name", "id", "uses"):
        if step.get(key):
            return str(step[key])
    lines = str(step.get("run", "")).strip().splitlines()
    if lines:
        first = lines[0].strip()
        return "run: " + (first if len(first) <= 40 else first[:39] + "...")
    return f"step {index + 1}"


def _truthy(value):
    return value is True or str(value).strip().lower() == "true"


class Auditor:
    """Applica tutte le regole a un workflow."""

    def __init__(self, path, workflow, trusted_owners=()):
        self.path = path
        self.workflow = workflow
        self.trusted = {o.lower() for o in trusted_owners}
        self.triggers = triggers_of(workflow)
        self.privileged = self.triggers & PRIVILEGED
        self.findings = []
        self._pins = {}                         # (uses, gravita') -> (finding, altre righe)

    def add(self, rule, severity, message, line, job="", step="", evidence=""):
        self.findings.append(Finding(rule, severity, RULES[rule][1], message, self.path,
                                     line, str(job), str(step), str(evidence)[:300]))

    def jobs(self):
        jobs = self.workflow.get("jobs")
        if not isinstance(jobs, Map):
            return []
        return [(str(job_id), job) for job_id, job in jobs.items() if isinstance(job, Map)]

    def run(self):
        self.check_privileged_trigger()
        self.check_permissions()
        self.check_unsecure_commands()
        for job_id, job in self.jobs():
            self.check_job_uses(job_id, job)
            self.check_self_hosted(job_id, job)
            self.check_job(job_id, job)
        for finding, lines in self._pins.values():
            if lines:
                finding.message += (f" Also used on line{'s' if len(lines) > 1 else ''} "
                                    f"{', '.join(str(n) for n in lines)}.")
        return self.findings

    # ---- AA010 ---------------------------------------------------------------------
    def check_privileged_trigger(self):
        risky = sorted(self.triggers & {"pull_request_target", "workflow_run"})
        if risky:
            on = self.workflow.get("on")
            line = line_of(on) or self.workflow.key_lines.get("on", 0)
            self.add("AA010", "info",
                     f"Runs on {', '.join(risky)}: with secrets and a write token, on events that "
                     "outsiders can cause. Make sure no step runs or interprets code or text from "
                     "the pull request.", line, evidence=", ".join(risky))

    # ---- AA004 ---------------------------------------------------------------------
    def check_permissions(self):
        top = self.workflow.get("permissions")
        if isinstance(top, str) and top.strip() == "write-all":
            self.add("AA004", "high", "The whole workflow gets a token with write access to "
                     "everything (permissions: write-all).", line_of(top), evidence="write-all")
        undeclared = []
        for job_id, job in self.jobs():
            perms = job.get("permissions")
            if isinstance(perms, str) and perms.strip() == "write-all":
                self.add("AA004", "high", f"Job '{job_id}' gets a token with write access to "
                         "everything (permissions: write-all).", line_of(perms), job=job_id,
                         evidence="write-all")
            if "permissions" not in job:
                undeclared.append(job_id)
        if "permissions" not in self.workflow and undeclared:
            severity = "medium" if self.privileged else "low"
            jobs_line = self.workflow.key_lines.get("jobs", 0)
            self.add("AA004", severity,
                     f"No permissions declared for: {', '.join(undeclared)}. The GITHUB_TOKEN then "
                     "gets the repository default, which is read/write on many repositories and "
                     "organizations. Declare `permissions: contents: read` at the top and widen "
                     "it per job only where needed.", jobs_line, evidence="(no permissions key)")

    # ---- AA008 ---------------------------------------------------------------------
    def check_unsecure_commands(self):
        scopes = [("", "", _mapping(self.workflow.get("env")))]
        for job_id, job in self.jobs():
            scopes.append((job_id, "", _mapping(job.get("env"))))
            for i, step in enumerate(_steps(job)):
                scopes.append((job_id, step_label(step, i), _mapping(step.get("env"))))
        for job_id, step, env in scopes:
            for key, value in env.items():
                if key.upper() == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and _truthy(value):
                    self.add("AA008", "high", "ACTIONS_ALLOW_UNSECURE_COMMANDS brings back the "
                             "set-env and add-path commands, which let any text printed by a step "
                             "change environment variables (and run code) for the next steps.",
                             env.key_lines.get(key, env.line), job=job_id, step=step, evidence=key)

    # ---- AA003 / AA006 per i job che richiamano un workflow riutilizzabile ------------
    def check_job_uses(self, job_id, job):
        if "uses" not in job:
            return
        uses = job["uses"]
        self.check_pin(uses, job_id, "", line_of(uses))
        parsed = parse_uses(uses)
        secrets = job.get("secrets")
        if (parsed["kind"] == "action" and parsed["owner"] not in self.trusted
                and isinstance(secrets, str) and secrets.strip() == "inherit"):
            self.add("AA006", "medium", f"Job '{job_id}' passes every secret of this repository "
                     f"to {parsed['name']}, a workflow in another repository. Pass only the "
                     "secrets it needs, by name.", line_of(secrets), job=job_id, evidence=str(uses))

    # ---- AA003 -----------------------------------------------------------------------
    def check_pin(self, uses, job_id, step, line):
        parsed = parse_uses(uses)
        if parsed["kind"] == "docker" and not parsed["pinned"]:
            self.add("AA003", "medium", f"Container image {parsed['image']} is referenced by tag: "
                     "whoever controls the image can replace it. Pin it by digest (@sha256:...).",
                     line, job=job_id, step=step, evidence=str(uses))
        if parsed["kind"] != "action" or parsed["pinned"] or parsed["owner"] in self.trusted:
            return
        what = "reusable workflow" if parsed["workflow"] else "action"
        if parsed["owner"] in FIRST_PARTY:
            severity, who = "low", f"an {what} published by GitHub"
        else:
            severity, who = "medium", f"a third-party {what}"
        key = (str(uses).strip(), severity)
        if key in self._pins:
            self._pins[key][1].append(line)
            return
        self.add("AA003", severity, f"{parsed['name']}@{parsed['ref']} ({who}) is referenced by a "
                 "tag or branch, which its maintainers (or an attacker with their credentials) can "
                 "move to different code. Pin the full commit SHA and keep the version in a comment.",
                 line, job=job_id, step=step, evidence=str(uses))
        self._pins[key] = (self.findings[-1], [])

    # ---- AA005 -----------------------------------------------------------------------
    def check_self_hosted(self, job_id, job):
        runs_on = job.get("runs-on")
        labels = []
        if isinstance(runs_on, str):
            labels = [runs_on]
        elif isinstance(runs_on, list):
            labels = [str(x) for x in runs_on]
        elif isinstance(runs_on, Map) and isinstance(runs_on.get("labels"), (list, str)):
            raw = runs_on["labels"]
            labels = [raw] if isinstance(raw, str) else [str(x) for x in raw]
        exposed = self.triggers & PR_TRIGGERS
        if any(label.strip().lower() == "self-hosted" for label in labels) and exposed:
            self.add("AA005", "high", f"Job '{job_id}' runs on a self-hosted runner and the "
                     f"workflow runs on {', '.join(sorted(exposed))}. On a public repository a pull "
                     "request from a fork can run its code on that machine; GitHub advises never "
                     "using self-hosted runners with public repositories.",
                     line_of(runs_on) or job.key_lines.get("runs-on", job.line), job=job_id,
                     evidence="self-hosted")

    # ---- regole sugli step: AA001, AA002, AA003, AA007, AA009 ------------------------
    def check_job(self, job_id, job):
        steps = _steps(job)
        tainted_workflow_env = self._tainted_env(self.workflow.get("env"))
        tainted_job_env = {**tainted_workflow_env, **self._tainted_env(job.get("env"))}
        unsafe_checkout = None
        for i, step in enumerate(steps):
            label = step_label(step, i)
            uses = step.get("uses")
            parsed = parse_uses(uses) if uses else {"kind": None}
            line = line_of(uses) or step.line
            if uses:
                self.check_pin(uses, job_id, label, line)
            name = parsed.get("name", "")
            with_ = _mapping(step.get("with"))

            if name == "actions/checkout":
                self._check_checkout(job_id, label, step, with_, line)
                if not (with_.get("persist-credentials") is False
                        or str(with_.get("persist-credentials", "")).strip().lower() == "false"):
                    unsafe_checkout = unsafe_checkout or label
            if name == "actions/upload-artifact" and unsafe_checkout:
                self._check_artifact(job_id, label, parsed, with_, line, unsafe_checkout)
            if "workflow_run" in self.triggers and self._downloads_artifact(parsed, step):
                self.add("AA009", "medium", "This workflow runs after another one (workflow_run) "
                         "and downloads its artifact. If that run was started by a pull request "
                         "from a fork, the artifact content is attacker-controlled: treat it as "
                         "data, never run it, source it or write it to GITHUB_ENV or GITHUB_OUTPUT.",
                         line, job=job_id, step=label, evidence=str(uses or step.get("run", ""))[:120])

            tainted = {**tainted_job_env, **self._tainted_env(step.get("env"))}
            if "run" in step:
                self._check_injection(job_id, label, step["run"], tainted, "shell script")
                self._check_run_checkout(job_id, label, step["run"])
            if name == "actions/github-script" and "script" in with_:
                self._check_injection(job_id, label, with_["script"], tainted, "JavaScript code")

    def _tainted_env(self, env):
        """Variabili d'ambiente il cui valore contiene testo non fidato: nome -> campo."""
        found = {}
        for key, value in _mapping(env).items():
            for _pos, expr in expressions(value):
                fields = untrusted_fields(expr)
                if fields:
                    found[key.lower()] = fields[0]
        return found

    def _check_checkout(self, job_id, label, step, with_, line):
        if not self.triggers & {"pull_request_target", "workflow_run", "issue_comment"}:
            return
        ref = normalize(str(with_.get("ref", "")))
        repo = normalize(str(with_.get("repository", "")))
        if PR_HEAD.search(ref) or PR_REPO.search(repo):
            trigger = ", ".join(sorted(self.triggers & {"pull_request_target", "workflow_run", "issue_comment"}))
            self.add("AA001", "critical", f"The workflow runs on {trigger} (with secrets and a write "
                     "token) and checks out the pull request's own code. If a later step builds, "
                     "installs or tests it, or runs a tool that reads its configuration, the "
                     "attacker's code runs with those privileges (a \"pwn request\").", line, job=job_id, step=label,
                     evidence=str(with_.get("ref") or with_.get("repository")))

    def _check_run_checkout(self, job_id, label, script):
        if not self.triggers & {"pull_request_target", "workflow_run", "issue_comment"}:
            return
        for match in RUN_CHECKOUT.finditer(str(script)):
            command = match.group(0)
            # gh pr checkout prende sempre il codice della PR; git solo se punta alla head
            # (refs/pull/..., pull/N/head, github.head_ref...). La base della PR e' fidata.
            if not (command.lstrip().startswith("gh") or "pull/" in command
                    or PR_HEAD.search(normalize(command))):
                continue
            self.add("AA001", "critical", "This privileged workflow fetches the pull request's code "
                     "from a script. If a later step builds, installs or tests it, or runs a tool "
                     "that reads its configuration, the attacker's code runs with the workflow's "
                     "secrets.",
                     expression_line(script, match.start()), job=job_id, step=label,
                     evidence=command.strip())
            return

    def _check_artifact(self, job_id, label, parsed, with_, line, checkout_label):
        paths = [p.strip() for p in str(with_.get("path", "")).splitlines() if p.strip()]
        if not any(p in ROOT_PATHS or ".git" in p for p in paths):
            return
        old_version = bool(re.match(r"^v?[123](\.|$)", parsed["ref"]))
        hidden = _truthy(with_.get("include-hidden-files", False))
        if old_version or hidden:
            reason = ("upload-artifact before v4 includes hidden files" if old_version
                      else "include-hidden-files is on")
            self.add("AA007", "high", f"The checkout step '{checkout_label}' leaves the token in "
                     f".git/config (persist-credentials is not false) and this step uploads the "
                     f"workspace, and {reason}: anyone who can download the artifact gets the token.",
                     line, job=job_id, step=label, evidence=", ".join(paths))

    @staticmethod
    def _downloads_artifact(parsed, step):
        """Scarica un artifact da un ALTRO run? Senza run-id, download-artifact prende quelli
        dello stesso run (caricati da un job precedente): quelli vanno bene."""
        if parsed.get("name") == "actions/download-artifact":
            return "run-id" in _mapping(step.get("with"))
        if parsed.get("name") == "dawidd6/action-download-artifact":
            return True                         # esiste per scaricare da altri workflow
        script = str(step.get("run", ""))
        return bool(re.search(r"\bgh\s+run\s+download\b", script)) and "github.run_id" not in script

    def _check_injection(self, job_id, label, script, tainted_env, language):
        seen = set()
        for pos, expr in expressions(script):
            fields = untrusted_fields(expr)
            via = None
            if not fields:
                names = [n for n in env_names(expr) if n in tainted_env]
                if names:
                    fields = [tainted_env[names[0]]]
                    via = names[0].upper()
            if fields:
                severity = "high" if self.privileged else "medium"
                detail = fields[0]
            else:
                inputs = input_fields(expr)
                if not inputs:
                    continue
                severity, detail = "low", inputs[0]
            key = (expr.strip(), detail)
            if key in seen:
                continue
            seen.add(key)
            self.add("AA002", severity, _injection_message(detail, via, language, severity),
                     expression_line(script, pos), job=job_id, step=label, evidence=expr.strip())


def _injection_message(field, via, language, severity):
    """Messaggio con la correzione concreta: la variabile d'ambiente da usare."""
    var = via or re.sub(r"[^A-Za-z0-9]+", "_", field.split(".")[-1].split("(")[0]).strip("_").upper() or "VALUE"
    if field.startswith("tojson"):
        var = "EVENT_JSON"
    use = f'"${var}"' if language == "shell script" else f"process.env.{var}"
    if via:
        fix = (f"Use {use} in the script (read when it runs) instead of ${{{{ env.{var} }}}} "
               "(pasted in before it runs).")
        source = f"{field} (through env.{var})"
    else:
        fix = f"Pass it through an environment variable: env: {var}: ${{{{ {field} }}}}, then {use}."
        source = field
    if severity == "low":
        return (f"{source} is expanded inside the {language}. It is chosen by whoever starts the "
                f"workflow, so the risk is lower, but the fix is the same. {fix}")
    what = "commands" if language == "shell script" else "code"
    return (f"{source} is text that anyone can write, and it is pasted into the {language} before "
            f"it runs: it can inject {what}. {fix}")


def audit(path, workflow, trusted_owners=()):
    """Tutti i finding di un workflow gia' letto (Map) con il suo percorso."""
    if not isinstance(workflow, Map):
        return []
    return Auditor(path, workflow, trusted_owners).run()
