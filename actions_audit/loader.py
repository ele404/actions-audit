"""Lettura dei workflow YAML conservando i numeri di riga.

yaml.safe_load butta via le posizioni: qui si compone l'albero dei nodi e lo si converte
a mano, cosi' ogni stringa, dizionario e lista sa da che riga del file viene. Serve per
dire "riga 42" nel report e nel SARIF.

Un workflow scaricato da un repo altrui e' input non fidato: dimensione massima del file,
profondita' massima e numero massimo di nodi proteggono da file enormi e dalle "bombe"
di alias YAML (pochi byte che espansi diventano milioni di elementi).
"""

import yaml

MAX_BYTES = 1_000_000
MAX_DEPTH = 64
MAX_NODES = 200_000


class WorkflowError(Exception):
    """Il file non e' un workflow leggibile (YAML non valido, troppo grande, ...)."""


class Scalar(str):
    """Una stringa che ricorda riga e stile YAML ("|" e ">" sono i blocchi multiriga)."""

    line = 0
    style = None


class Map(dict):
    """Un dizionario con la riga di inizio e la riga di ogni chiave."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.line = 0
        self.key_lines = {}


class Seq(list):
    """Una lista con la riga di inizio."""

    line = 0


class _Converter:
    def __init__(self, loader):
        self.loader = loader
        self.count = 0

    def convert(self, node, depth=0):
        self.count += 1
        if self.count > MAX_NODES:
            raise WorkflowError(f"too many YAML nodes (more than {MAX_NODES}, alias expansion?)")
        if depth > MAX_DEPTH:
            raise WorkflowError(f"YAML nested deeper than {MAX_DEPTH} levels")
        line = node.start_mark.line + 1

        if isinstance(node, yaml.ScalarNode):
            value = self.loader.construct_object(node)
            if isinstance(value, str):
                value = Scalar(value)
                value.line = line
                value.style = node.style
            return value

        # tag personalizzati (es. !!python/object/apply) su liste e dizionari: SafeLoader li
        # rifiuterebbe solo costruendoli, e qui i nodi li costruisco io. Li rifiuto subito.
        if not isinstance(node, yaml.ScalarNode) and node.tag not in (
                "tag:yaml.org,2002:seq", "tag:yaml.org,2002:map"):
            raise WorkflowError(f"line {line}: unsupported YAML tag {node.tag}")

        if isinstance(node, yaml.SequenceNode):
            result = Seq(self.convert(child, depth + 1) for child in node.value)
            result.line = line
            return result

        result = Map()
        result.line = line
        merges = []
        for key_node, value_node in node.value:
            # Chiavi sempre come testo originale: per YAML 1.1 (PyYAML) "on" e' il booleano
            # True, per GitHub e' la parola "on". Senza questo ogni workflow perderebbe
            # la sezione dei trigger.
            if isinstance(key_node, yaml.ScalarNode):
                key = str(key_node.value)
            else:
                raise WorkflowError(f"line {key_node.start_mark.line + 1}: mapping keys must be plain values")
            if key == "<<" and key_node.tag == "tag:yaml.org,2002:merge":
                merges.append(self.convert(value_node, depth + 1))
                continue
            result[key] = self.convert(value_node, depth + 1)
            result.key_lines[key] = key_node.start_mark.line + 1
        # chiavi di merge ("<<: *anchor"): valgono solo per le chiavi non scritte a mano
        for merged in merges:
            for item in (merged if isinstance(merged, list) else [merged]):
                if isinstance(item, Map):
                    for key, value in item.items():
                        if key not in result:
                            result[key] = value
                            result.key_lines[key] = item.key_lines.get(key, item.line)
        return result


def load_yaml(text):
    """Testo YAML -> struttura con Scalar/Map/Seq. Solleva WorkflowError se non va."""
    if len(text.encode("utf-8", errors="replace")) > MAX_BYTES:
        raise WorkflowError(f"file larger than {MAX_BYTES} bytes")
    loader = yaml.SafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        return _Converter(loader).convert(node)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f"line {mark.line + 1}: " if mark is not None else ""
        problem = getattr(exc, "problem", None) or str(exc).splitlines()[0]
        raise WorkflowError(f"invalid YAML: {where}{problem}") from None
    except RecursionError:
        raise WorkflowError("YAML structure too deep") from None
    finally:
        loader.dispose()


def line_of(value, default=0):
    """Riga di un valore letto da load_yaml (0 se non la conosce, per esempio un booleano)."""
    return getattr(value, "line", default) or default


def expression_line(value, offset):
    """Riga del carattere numero `offset` dentro una stringa (anche nei blocchi "|")."""
    base = line_of(value)
    if not base:
        return 0
    before = value[:offset].count("\n")
    # in un blocco "|" o ">" il testo comincia alla riga dopo quella della chiave
    if getattr(value, "style", None) in ("|", ">"):
        base += 1
    return base + before
