# Responsible use

actions-audit only reads: local files, or public files through GitHub's official API. It does not exploit anything, open pull requests or touch any repository.

What it finds in someone else's repository can still be a real, exploitable vulnerability. So:

- **Scan your own repositories freely**, and those of organizations that asked you to (for example as part of a security assessment, in writing).
- **If you find something serious in a project that is not yours**, do not test it. Opening a pull request or an issue to "prove" an injection runs code on the project's infrastructure and can leak its secrets: that is an attack, whatever the intention. Report it privately instead, through the project's `SECURITY.md` or GitHub's private vulnerability reporting ("Report a vulnerability" in the Security tab), with the file, the line and the fix.
- **Do not publish reports about other people's repositories.** Save them outside this checkout; as a safety net the `.gitignore` covers SARIF, JSON and `report*.md` files in any folder except the fictional ones in `examples/`.
- **Respect the API limits.** `--max-repos` exists so a scan of a large organization does not hammer GitHub; use a token rather than retrying without one.

I built this tool to understand CI/CD supply-chain attacks and to check my own pipelines. Use it the same way. The author takes no responsibility for misuse.
