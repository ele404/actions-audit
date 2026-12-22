"""Scarica i workflow dei repository pubblici di un utente o di un'organizzazione GitHub.

Solo letture con l'API REST ufficiale; il token (facoltativo) viene da GITHUB_TOKEN e
alza il limite da 60 a 5000 richieste l'ora. Non finisce mai nei messaggi o nei report.
Tutto quello che arriva dall'API e' trattato come non fidato: nomi di repo e di file
vengono validati prima di costruirci sopra un URL.
"""

import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
WORKFLOW_FILE = re.compile(r"^[A-Za-z0-9._-]{1,200}\.ya?ml$")
MAX_FILE = 1_000_000


class GitHubError(Exception):
    """Errore nel leggere da GitHub."""


class FatalGitHubError(GitHubError):
    """Errore che vale per tutte le richieste successive (limite raggiunto, token rifiutato):
    inutile continuare con gli altri repo."""


class Client:
    def __init__(self, token=None, api_url=None, timeout=15):
        self.token = token
        self.api = (api_url or os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
        self.timeout = timeout
        self.requests = 0

    def get(self, path, params=None):
        url = f"{self.api}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "actions-audit"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        self.requests += 1
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers),
                                        timeout=self.timeout) as response:
                return json.loads(response.read(5_000_000).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            remaining = exc.headers.get("X-RateLimit-Remaining") if exc.headers else None
            exc.close()                         # la risposta d'errore tiene aperta la connessione
            if exc.code == 429 or (exc.code == 403 and remaining == "0"):
                raise FatalGitHubError("GitHub API rate limit reached. Wait an hour, or set GITHUB_TOKEN "
                                  "(a token with no scopes is enough for public repositories).") from None
            if exc.code == 401:
                raise FatalGitHubError("GitHub rejected the token in GITHUB_TOKEN (401).") from None
            raise _NotFound(path) if exc.code == 404 else GitHubError(
                f"GitHub API error {exc.code} on {path}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise FatalGitHubError(f"cannot reach {self.api}: {reason}") from None
        except ValueError:
            raise GitHubError(f"GitHub returned something that is not JSON for {path}") from None


class _NotFound(Exception):
    pass


def owner_workflows(owner, client, max_repos=100, include_forks=False, include_archived=False):
    """Restituisce (workflow, problemi): workflow e' una lista di (percorso, testo),
    problemi una lista di messaggi per i repo che non e' stato possibile leggere."""
    if not OWNER.match(owner or ""):
        raise GitHubError(f"'{owner}' is not a valid GitHub user or organization name")
    repos, page = [], 1
    while len(repos) < max_repos:
        try:
            batch = client.get(f"/users/{owner}/repos", {"per_page": 100, "page": page, "sort": "full_name"})
        except _NotFound:
            raise GitHubError(f"GitHub user or organization '{owner}' not found") from None
        if not isinstance(batch, list) or not batch:
            break
        for repo in batch:
            if not isinstance(repo, dict) or not REPO.match(str(repo.get("name", ""))):
                continue
            if repo.get("fork") and not include_forks:
                continue
            if repo.get("archived") and not include_archived:
                continue
            repos.append(repo["name"])
        if len(batch) < 100:
            break
        page += 1
    repos = repos[:max_repos]

    workflows, problems = [], []
    for name in repos:
        base = f"/repos/{owner}/{name}/contents/.github/workflows"
        try:
            listing = client.get(base)
        except _NotFound:
            continue                                   # nessuna cartella di workflow
        except FatalGitHubError:
            raise
        except GitHubError as exc:
            problems.append(f"{owner}/{name}: {exc}")
            continue
        if not isinstance(listing, list):
            continue
        for item in listing:
            if not isinstance(item, dict) or item.get("type") != "file":
                continue
            filename = str(item.get("name", ""))
            if not WORKFLOW_FILE.match(filename):
                continue
            display = f"{owner}/{name}/.github/workflows/{filename}"
            if isinstance(item.get("size"), int) and item["size"] > MAX_FILE:
                problems.append(f"{display}: larger than {MAX_FILE} bytes, skipped")
                continue
            try:
                data = client.get(f"{base}/{filename}")
                text = base64.b64decode(data.get("content", ""), validate=False).decode("utf-8")
            except _NotFound:
                problems.append(f"{display}: disappeared while reading")
                continue
            except FatalGitHubError:
                raise
            except GitHubError as exc:
                problems.append(f"{display}: {exc}")
                continue
            except (ValueError, AttributeError, UnicodeDecodeError):
                problems.append(f"{display}: content could not be decoded")
                continue
            workflows.append((display, text))
    return workflows, problems
