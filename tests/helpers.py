"""Funzioni comuni ai test."""

import textwrap

from actions_audit.loader import load_yaml
from actions_audit.rules import audit


def findings(workflow_text, trusted=()):
    """Analizza un workflow scritto nel test e restituisce i finding."""
    data = load_yaml(textwrap.dedent(workflow_text))
    return audit("wf.yml", data, trusted)


def rules_of(workflow_text, rule, trusted=()):
    return [f for f in findings(workflow_text, trusted) if f.rule == rule]
