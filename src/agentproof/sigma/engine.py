"""Sigma-subset evaluator.

Owner role: SigmaWriter

Supported field modifiers
-------------------------
Match type (at most one): ``contains``, ``startswith``, ``endswith``, ``re``
(with optional ``i``/``m``/``s`` flags), ``cidr``, ``exists``, ``lt``,
``lte``, ``gt``, ``gte`` and ``fieldref``. With none of these, values are
compared for equality and Sigma wildcards (``*``, ``?``, escaped with ``\\``)
apply.

Value transformations, applied to the rule's values before matching, in this
order: ``wide``/``utf16le``/``utf16be``/``utf16`` (only with a base64
modifier), ``base64`` or ``base64offset`` (``base64offset`` needs
``contains``), ``windash``.

Other modifiers: ``all`` (every listed value must match instead of any) and
``cased`` (case-sensitive comparison; the default is case-insensitive).

Null handling: ``field: null`` matches an absent field or a null value;
``field|exists: false`` matches an absent field only. When the event field is
a list, the selection matches if any element matches.
"""

from __future__ import annotations

import base64
import fnmatch
import ipaddress
import itertools
import os
import re
from dataclasses import dataclass, field
from importlib import resources
from typing import Any, Dict, Iterable, List, Optional, Sequence

from agentproof.contracts.canonical import parse_iso
from agentproof.sigma.yaml_lite import load_yaml

_MISSING = object()
_SPAN = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_MATCH_TYPES = {"contains", "startswith", "endswith", "re", "cidr", "exists", "lt", "lte", "gt", "gte", "fieldref"}
_ENCODINGS = {"wide": "utf-16-le", "utf16le": "utf-16-le", "utf16be": "utf-16-be", "utf16": "utf-16"}
_TRANSFORMS = {"base64", "base64offset", "windash"} | set(_ENCODINGS)
_RE_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
_MODIFIERS = _MATCH_TYPES | _TRANSFORMS | {"all", "cased"} | set(_RE_FLAGS)
_WINDASH = ("-", "/", "\u2013", "\u2014", "\u2015")
_WINDASH_MAX = 4  # cap on dash positions expanded combinatorially per value
_TOKEN = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|\ball of\b|\d+ of\b|[A-Za-z0-9_*]+")


class RuleError(ValueError):
    pass


def default_rule_dir() -> str:
    return str(resources.files("agentproof.sigma").joinpath("rules"))


#: Bundled rule packs. ``core`` is the original pack and the default for ``RuleSet.from_dir()``.
RULE_PACKS = {
    "core": "rules",
    "linux": "packs/linux_process_creation",
    "agent": "packs/agent",
}


def available_packs() -> List[str]:
    return sorted(RULE_PACKS)


def pack_dir(name: str) -> str:
    if name not in RULE_PACKS:
        raise RuleError(f"unknown rule pack {name!r}; choose from {available_packs()}")
    return str(resources.files("agentproof.sigma").joinpath(*RULE_PACKS[name].split("/")))


def get_field(event: Dict[str, Any], name: str) -> Any:
    if name in event:
        return event[name]
    current: Any = event
    for part in name.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return _MISSING
    return current


# ------------------------------------------------------------- modifiers
@dataclass(frozen=True)
class FieldSpec:
    """A parsed ``field|mod|mod`` key."""

    name: str
    mods: tuple

    @property
    def match_type(self) -> Optional[str]:
        found = [m for m in self.mods if m in _MATCH_TYPES]
        return found[0] if found else None

    @property
    def cased(self) -> bool:
        return "cased" in self.mods


def parse_field_key(key: str) -> FieldSpec:
    """Parse and validate a detection key such as ``CommandLine|base64offset|contains``."""
    name, *mods = key.split("|")
    if not name:
        raise RuleError(f"empty field name in {key!r}")
    unknown = set(mods) - _MODIFIERS
    if unknown:
        raise RuleError(f"unsupported modifier(s) {sorted(unknown)} on {name}")
    spec = FieldSpec(name, tuple(mods))
    kinds = [m for m in mods if m in _MATCH_TYPES]
    if len(kinds) > 1:
        raise RuleError(f"{name}: conflicting match modifiers {kinds}")
    kind = spec.match_type
    if set(mods) & set(_RE_FLAGS) and kind != "re":
        raise RuleError(f"{name}: regex flags i/m/s need the 're' modifier")
    if "base64" in mods and "base64offset" in mods:
        raise RuleError(f"{name}: use either base64 or base64offset, not both")
    if "base64offset" in mods and kind != "contains":
        raise RuleError(f"{name}: base64offset must be combined with contains")
    if set(mods) & set(_ENCODINGS) and not {"base64", "base64offset"} & set(mods):
        raise RuleError(f"{name}: utf16/wide encodings are only supported together with base64/base64offset")
    if kind in ("re", "cidr", "exists", "lt", "lte", "gt", "gte") and set(mods) & _TRANSFORMS:
        raise RuleError(f"{name}: value transformations cannot be combined with '{kind}'")
    return spec


def _encode(value: str, mods: Sequence[str]) -> bytes:
    for m in mods:
        if m in _ENCODINGS:
            data = value.encode(_ENCODINGS[m])
            return data
    return value.encode("utf-8")


def base64_offsets(data: bytes) -> List[str]:
    """The three shift-invariant base64 fragments of ``data`` (Sigma ``base64offset``)."""
    start = (0, 2, 3)
    end = (None, -3, -2)
    out = []
    for i in range(3):
        encoded = base64.b64encode(b" " * i + data).decode("ascii")
        out.append(encoded[start[i]:end[(len(data) + i) % 3]])
    return out


def windash_variants(value: str) -> List[str]:
    """Expand dashes that start a command-line flag into '-', '/' and Unicode dash variants."""
    positions = [i for i, ch in enumerate(value) if ch in "-/" and (i == 0 or value[i - 1] == " ")]
    positions = positions[:_WINDASH_MAX]
    if not positions:
        return [value]
    out = []
    for combo in itertools.product(_WINDASH, repeat=len(positions)):
        chars = list(value)
        for pos, ch in zip(positions, combo, strict=True):
            chars[pos] = ch
        out.append("".join(chars))
    return out


def _transform(value: Any, spec: FieldSpec) -> List[Any]:
    """Apply value transformations; returns the OR-list of concrete values."""
    if value is None or isinstance(value, bool) or not set(spec.mods) & _TRANSFORMS:
        return [value]
    text = str(value)
    values = windash_variants(text) if "windash" in spec.mods else [text]
    if "base64" in spec.mods:
        values = [base64.b64encode(_encode(v, spec.mods)).decode("ascii") for v in values]
    elif "base64offset" in spec.mods:
        values = [frag for v in values for frag in base64_offsets(_encode(v, spec.mods))]
    return values


def _wildcard_regex(pattern: str) -> str:
    """Translate a Sigma wildcard string (``*``, ``?``, ``\\`` escapes) to a regex body."""
    out, i = [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return "".join(out)


def _string_match(actual: str, expected: str, kind: Optional[str], cased: bool, literal: bool = False) -> bool:
    body = re.escape(expected) if literal else _wildcard_regex(expected)
    if kind == "contains":
        body = ".*" + body + ".*"
    elif kind == "startswith":
        body = body + ".*"
    elif kind == "endswith":
        body = ".*" + body
    flags = re.DOTALL | (0 if cased else re.IGNORECASE)
    return re.fullmatch(body, actual, flags) is not None


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _match_value(actual: Any, expected: Any, spec: FieldSpec, event: Optional[Dict[str, Any]] = None) -> bool:
    if isinstance(actual, list):
        return any(_match_value(a, expected, spec, event) for a in actual)
    if actual is _MISSING or actual is None:
        return expected is None
    if expected is None:
        return False
    kind = spec.match_type
    if kind == "fieldref":
        other = get_field(event or {}, str(expected))
        if other is _MISSING or other is None:
            return False
        return _string_match(str(actual), str(other), None, spec.cased, literal=True)
    if kind in ("lt", "lte", "gt", "gte"):
        a, e = _number(actual), _number(expected)
        if a is None or e is None:
            return False
        return {"lt": a < e, "lte": a <= e, "gt": a > e, "gte": a >= e}[kind]
    if isinstance(expected, bool) or isinstance(actual, bool):
        return str(actual).lower() == str(expected).lower()
    a, e = str(actual), str(expected)
    if kind == "re":
        flags = 0
        for m in spec.mods:
            flags |= _RE_FLAGS.get(m, 0)
        return re.search(e, a, flags) is not None
    if kind == "cidr":
        try:
            return ipaddress.ip_address(a) in ipaddress.ip_network(e, strict=False)
        except ValueError:
            return False
    return _string_match(a, e, kind, spec.cased)


def _match_field(event: Dict[str, Any], key: str, expected: Any) -> bool:
    spec = parse_field_key(key)
    actual = get_field(event, spec.name)
    if spec.match_type == "exists":
        if not isinstance(expected, bool):
            raise RuleError(f"{spec.name}|exists expects true or false")
        return (actual is not _MISSING) == expected
    raw = expected if isinstance(expected, list) else [expected]
    groups = [_transform(v, spec) for v in raw]
    if not groups:
        return False

    def group_hits(group: Iterable[Any]) -> bool:
        return any(_match_value(actual, v, spec, event) for v in group)

    if "all" in spec.mods:
        return all(group_hits(g) for g in groups)
    return any(group_hits(g) for g in groups)


def _keyword_match(event: Dict[str, Any], keywords: Sequence[Any]) -> bool:
    blob = " ".join(str(v) for k, v in event.items() if not str(k).startswith("_")).lower()
    return any(_string_match(blob, str(x).lower(), "contains", False) for x in keywords)


def match_selection(event: Dict[str, Any], selection: Any) -> bool:
    if isinstance(selection, list):
        if selection and all(isinstance(x, dict) for x in selection):
            return any(match_selection(event, x) for x in selection)
        if any(isinstance(x, (dict, list)) for x in selection):
            raise RuleError("a selection list must hold only mappings or only keywords")
        return _keyword_match(event, selection)
    if not isinstance(selection, dict):
        raise RuleError("a selection must be a mapping or a list")
    return all(_match_field(event, k, v) for k, v in selection.items())


def validate_selection(selection: Any) -> None:
    """Raise :class:`RuleError` for malformed selections without needing an event."""
    if isinstance(selection, list):
        for item in selection:
            if isinstance(item, dict):
                validate_selection(item)
        return
    if not isinstance(selection, dict):
        raise RuleError("a selection must be a mapping or a list")
    for key, value in selection.items():
        spec = parse_field_key(str(key))
        if spec.match_type == "exists" and not isinstance(value, bool):
            raise RuleError(f"{spec.name}|exists expects true or false")
        if spec.match_type == "re":
            for v in value if isinstance(value, list) else [value]:
                try:
                    re.compile(str(v))
                except re.error as exc:
                    raise RuleError(f"{spec.name}: invalid regex {v!r}: {exc}") from exc
        if spec.match_type == "cidr":
            for v in value if isinstance(value, list) else [value]:
                try:
                    ipaddress.ip_network(str(v), strict=False)
                except ValueError as exc:
                    raise RuleError(f"{spec.name}: invalid CIDR {v!r}") from exc


class Condition:
    """Recursive-descent parser for Sigma condition strings."""

    def __init__(self, text: str, names: List[str]):
        self.text = text
        self.tokens = _TOKEN.findall(text)
        leftover = _TOKEN.sub(" ", text).strip()
        if leftover:
            raise RuleError(f"unsupported syntax {leftover!r} in condition {text!r}")
        if not self.tokens:
            raise RuleError("empty condition")
        self.names = names
        self._validate()

    def _validate(self) -> None:
        dummy = {n: False for n in self.names}
        self.evaluate(dummy)

    def evaluate(self, results: Dict[str, bool]) -> bool:
        self.i, self.results = 0, results
        value = self._or()
        if self.i != len(self.tokens):
            raise RuleError(f"trailing tokens in condition {self.text!r}")
        return value

    def _peek(self) -> Optional[str]:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def _or(self) -> bool:
        value = self._and()
        while self._peek() == "or":
            self.i += 1
            rhs = self._and()
            value = value or rhs
        return value

    def _and(self) -> bool:
        value = self._not()
        while self._peek() == "and":
            self.i += 1
            rhs = self._not()
            value = value and rhs
        return value

    def _not(self) -> bool:
        if self._peek() == "not":
            self.i += 1
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        token = self._peek()
        self.i += 1
        if token is None:
            raise RuleError(f"unexpected end of condition {self.text!r}")
        if token == "(":
            value = self._or()
            if self._peek() != ")":
                raise RuleError(f"missing ')' in condition {self.text!r}")
            self.i += 1
            return value
        if token == "all of" or re.fullmatch(r"\d+ of", token):
            pattern = self._peek()
            self.i += 1
            if pattern is None:
                raise RuleError("quantifier without pattern")
            if pattern in ("(", ")", "and", "or", "not"):
                raise RuleError(f"quantifier needs a selection pattern in {self.text!r}")
            # ``them`` covers every selection except identifiers starting with an underscore.
            names = ([n for n in self.names if not n.startswith("_")] if pattern == "them"
                     else [n for n in self.names if fnmatch.fnmatchcase(n, pattern)])
            if not names:
                raise RuleError(f"pattern {pattern!r} matches no selection")
            hits = sum(1 for n in names if self.results[n])
            return hits == len(names) if token == "all of" else hits >= int(token.split()[0])
        if token in self.results:
            return self.results[token]
        raise RuleError(f"unknown identifier {token!r} in condition {self.text!r}")


@dataclass
class Rule:
    doc: Dict[str, Any]
    source: str = "<memory>"
    selections: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for key in ("title", "id"):
            if key not in self.doc:
                raise RuleError(f"{self.source}: missing required field '{key}'")
        self.correlation = self.doc.get("correlation")
        if self.correlation:
            for key in ("type", "rules", "timespan", "condition"):
                if key not in self.correlation:
                    raise RuleError(f"{self.source}: correlation missing '{key}'")
            if self.correlation["type"] != "event_count":
                raise RuleError(f"{self.source}: only event_count correlations are supported")
            self.cond = None
            return
        detection = dict(self.doc.get("detection") or {})
        if "condition" not in detection:
            raise RuleError(f"{self.source}: detection.condition is required")
        cond = detection.pop("condition")
        self.selections = detection
        for name, selection in detection.items():
            try:
                validate_selection(selection)
            except RuleError as exc:
                raise RuleError(f"{self.source}: selection {name!r}: {exc}") from exc
        # A list of conditions is treated as their logical OR.
        conditions = [cond] if isinstance(cond, str) else list(cond or [])
        if not conditions or not all(isinstance(c, str) for c in conditions):
            raise RuleError(f"{self.source}: detection.condition must be a string or a list of strings")
        text = conditions[0] if len(conditions) == 1 else " or ".join(f"({c})" for c in conditions)
        self.cond = Condition(text, list(detection))

    @property
    def id(self) -> str:
        return self.doc["id"]

    @property
    def title(self) -> str:
        return self.doc["title"]

    @property
    def name(self) -> Optional[str]:
        return self.doc.get("name")

    @property
    def level(self) -> str:
        return self.doc.get("level", "medium")

    @property
    def tags(self) -> List[str]:
        return [str(t).lower() for t in self.doc.get("tags", [])]

    def logsource_ok(self, event: Dict[str, Any]) -> bool:
        source = event.get("_logsource", {})
        return all(source.get(k) == v for k, v in (self.doc.get("logsource") or {}).items())

    def matches(self, event: Dict[str, Any]) -> bool:
        if self.correlation or not self.logsource_ok(event):
            return False
        return self.cond.evaluate({n: match_selection(event, s) for n, s in self.selections.items()})


@dataclass
class Alert:
    rule_id: str
    title: str
    level: str
    tags: List[str]
    event_ids: List[str]
    kind: str = "single"
    group: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


class RuleSet:
    def __init__(self, rules: Sequence[Rule] = ()):
        self.rules: List[Rule] = []
        for rule in rules:
            self.add(rule)

    def add(self, rule: Rule) -> None:
        if any(r.id == rule.id for r in self.rules):
            raise RuleError(f"duplicate rule id {rule.id}")
        self.rules.append(rule)

    @classmethod
    def from_dir(cls, path: Optional[str] = None) -> "RuleSet":
        path = path or default_rule_dir()
        rules = []
        for name in sorted(os.listdir(path)):
            if name.endswith((".yml", ".yaml")):
                with open(os.path.join(path, name), encoding="utf-8") as fh:
                    rules.append(Rule(load_yaml(fh.read()), source=name))
        return cls(rules)

    @classmethod
    def from_packs(cls, names: Optional[Sequence[str]] = None) -> "RuleSet":
        """Load one or more bundled packs (default: all of them) into one rule set."""
        rules: List[Rule] = []
        for name in names or available_packs():
            rules.extend(cls.from_dir(pack_dir(name)).rules)
        return cls(rules)

    def by_name(self) -> Dict[str, Rule]:
        return {r.name: r for r in self.rules if r.name}

    def _correlate(self, rule: Rule, events: Sequence[Dict[str, Any]]) -> List[Alert]:
        c = rule.correlation
        names = self.by_name()
        missing = [n for n in c["rules"] if n not in names]
        if missing:
            raise RuleError(f"{rule.id}: correlation references unknown rule(s) {missing}")
        base = [names[n] for n in c["rules"]]
        hits = sorted((e for e in events if any(b.matches(e) for b in base)), key=lambda e: e["@timestamp"])
        span = int(str(c["timespan"])[:-1]) * _SPAN[str(c["timespan"])[-1]]
        group_by = c.get("group-by", [])
        groups: Dict[tuple, List[Dict[str, Any]]] = {}
        for e in hits:
            groups.setdefault(tuple(str(get_field(e, g)) for g in group_by), []).append(e)
        threshold = int(c["condition"]["gte"])
        alerts = []
        for key, items in groups.items():
            ids: List[str] = []
            for j, e in enumerate(items):
                t = parse_iso(e["@timestamp"])
                window = [x for x in items[: j + 1] if (t - parse_iso(x["@timestamp"])).total_seconds() <= span]
                if len(window) >= threshold:
                    ids.extend(x["_id"] for x in window if x["_id"] not in ids)
            if ids:
                alerts.append(Alert(rule.id, rule.title, rule.level, rule.tags, ids, "correlation", list(key)))
        return alerts

    def evaluate(self, events: Sequence[Dict[str, Any]], include_informational: bool = False) -> List[Alert]:
        building_blocks = {n for r in self.rules if r.correlation for n in r.correlation["rules"]}
        alerts: List[Alert] = []
        for rule in self.rules:
            if rule.correlation:
                alerts.extend(self._correlate(rule, events))
                continue
            if not include_informational and (rule.name in building_blocks or rule.level == "informational"):
                continue
            ids = [e["_id"] for e in events if rule.matches(e)]
            if ids:
                alerts.append(Alert(rule.id, rule.title, rule.level, rule.tags, ids))
        return alerts
