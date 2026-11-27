"""Sigma-subset rule engine, rule pack and rule drafting.

Owner role: SigmaWriter

The engine evaluates a documented subset of the Sigma specification against
synthetic events: field maps (AND), value lists (OR), list-of-maps (OR),
keyword lists, Sigma wildcards; modifiers ``contains``, ``startswith``,
``endswith``, ``re`` (+ ``i``/``m``/``s``), ``cidr``, ``exists``, ``all``,
``cased``, ``base64``, ``base64offset``, ``wide``/``utf16*``, ``windash``,
``lt``/``lte``/``gt``/``gte`` and ``fieldref``; null values; conditions with
``and``/``or``/``not``/parentheses (standard precedence), ``N of x*``,
``all of x*``, ``them`` and condition lists; and ``event_count`` correlations
with ``group-by``/``timespan``/``gte``. It is not a full Sigma implementation
(no value/temporal correlations, no field mappings or backends).

Rule packs (see :data:`RULE_PACKS`): ``core`` (the original pack, the default
for :meth:`RuleSet.from_dir`), ``linux`` (Linux ``process_creation``) and
``agent`` (LLM gateway, agent tool gateway, agent sandbox file and egress
logs). Pack rules are project-local (``ap-lnx-*``, ``ap-agt-*``), marked
``status: experimental`` and ``mapping: indicative``; they are not taken from
or verified against SigmaHQ.

Rules are YAML. PyYAML is used when installed; otherwise a small built-in
loader handles the YAML subset the rule packs use.
"""

from agentproof.sigma.yaml_lite import load_yaml, dump_yaml
from agentproof.sigma.engine import (
    RULE_PACKS,
    Alert,
    Rule,
    RuleError,
    RuleSet,
    available_packs,
    default_rule_dir,
    pack_dir,
)
from agentproof.sigma.writer import draft_rule

__all__ = ["load_yaml", "dump_yaml", "Alert", "Rule", "RuleSet", "RuleError", "default_rule_dir", "draft_rule",
           "RULE_PACKS", "available_packs", "pack_dir"]
