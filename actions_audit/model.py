"""Finding e livelli di gravita'."""

from dataclasses import asdict, dataclass

SEVERITIES = ["info", "low", "medium", "high", "critical"]
RANK = {name: i for i, name in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule: str            # es. "AA002"
    severity: str        # uno di SEVERITIES
    title: str           # titolo breve della regola
    message: str         # cosa e' stato trovato, in questo punto preciso
    file: str            # percorso del workflow (relativo, o owner/repo/... per GitHub)
    line: int            # riga nel file (0 se non nota)
    job: str = ""
    step: str = ""
    evidence: str = ""   # il pezzo di workflow che ha fatto scattare la regola

    def to_dict(self):
        return asdict(self)


def at_least(severity, minimum):
    return RANK[severity] >= RANK[minimum]
