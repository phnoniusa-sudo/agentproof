"""Curated technique catalog.

Owner role: ThreatIntel
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

_ID = re.compile(r"^(T\d{4}(\.\d{3})?|AML\.T\d{4}(\.\d{3})?)$")


@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    framework: str
    tactic: str
    telemetry: tuple
    detection_notes: str
    data_sources: tuple = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not _ID.match(self.technique_id):
            raise ValueError(f"malformed technique id {self.technique_id!r}")
        if self.framework not in ("ATT&CK", "ATLAS"):
            raise ValueError("framework must be ATT&CK or ATLAS")

    @property
    def sigma_tag(self) -> str:
        """Tag used in Sigma rules, e.g. ``attack.t1110`` or ``atlas.aml.t0051``."""
        prefix = "attack" if self.framework == "ATT&CK" else "atlas"
        return f"{prefix}.{self.technique_id.lower()}"


_DEFAULT = [
    Technique("T1110", "Brute Force", "ATT&CK", "credential-access", ("auth_failure", "auth_success"),
              "Many failed sign-ins for one account in a short window, optionally followed by success.",
              ("identity-provider sign-in logs",)),
    Technique("T1078", "Valid Accounts", "ATT&CK", "initial-access", ("auth_success",),
              "Successful sign-in without MFA from an address outside the expected ranges.",
              ("identity-provider sign-in logs",)),
    Technique("T1098", "Account Manipulation", "ATT&CK", "persistence", ("iam_role_assigned",),
              "Privileged role granted outside change management.", ("cloud audit logs",)),
    Technique("T1552", "Unsecured Credentials", "ATT&CK", "credential-access", ("file_read",),
              "Reads of files that commonly hold credentials (env files, exported password lists).",
              ("file access logs",)),
    Technique("T1562.008", "Impair Defenses: Disable or Modify Cloud Logs", "ATT&CK", "defense-evasion",
              ("audit_logging_disabled",), "Audit logging stopped or its destination changed.",
              ("cloud audit logs",)),
    Technique("T1048", "Exfiltration Over Alternative Protocol", "ATT&CK", "exfiltration", ("dns_query",),
              "Unusually long or high-entropy DNS labels to a single domain.", ("DNS resolver logs",)),
    Technique("T1087", "Account Discovery", "ATT&CK", "discovery", ("directory_query",),
              "One principal enumerating many directory accounts.", ("directory service logs",)),
    Technique("T1059", "Command and Scripting Interpreter", "ATT&CK", "execution", ("tool_call",),
              "An agent requesting a command-execution capability.", ("agent gateway logs",)),
    Technique("AML.T0051", "LLM Prompt Injection", "ATLAS", "initial-access", ("llm_prompt",),
              "Instruction-override language in user input or retrieved documents.",
              ("LLM gateway prompt logs",)),
    Technique("AML.T0057", "LLM Data Leakage", "ATLAS", "exfiltration", ("llm_response",),
              "Model output containing secrets or other tenants' data.", ("LLM gateway response logs",)),
    Technique("AML.T0053", "LLM Plugin Compromise", "ATLAS", "execution", ("tool_call",),
              "Model-initiated calls to high-risk tools, or tool arguments carrying injected content.",
              ("agent gateway logs",)),
    Technique("AML.T0054", "LLM Jailbreak", "ATLAS", "privilege-escalation", ("llm_prompt",),
              "Role-play or persona prompts intended to bypass the model's guardrails.",
              ("LLM gateway prompt logs",)),
    Technique("AML.T0056", "LLM Meta Prompt Extraction", "ATLAS", "discovery", ("llm_prompt",),
              "Requests to reveal the system prompt or hidden instructions.", ("LLM gateway prompt logs",)),
    # --- Extended entries used by the Linux process_creation and agent rule packs. Names follow
    # MITRE ATT&CK / ATLAS; the rule-to-technique mappings that use them are indicative.
    Technique("T1087.001", "Account Discovery: Local Account", "ATT&CK", "discovery", ("process_creation",),
              "Reads of local account databases or enumeration utilities.", ("Linux process creation",)),
    Technique("T1033", "System Owner/User Discovery", "ATT&CK", "discovery", ("process_creation",),
              "Identity utilities such as whoami or id run by unusual parents.", ("Linux process creation",)),
    Technique("T1082", "System Information Discovery", "ATT&CK", "discovery", ("process_creation",),
              "Kernel and OS release enumeration.", ("Linux process creation",)),
    Technique("T1016", "System Network Configuration Discovery", "ATT&CK", "discovery", ("process_creation",),
              "Interface and routing enumeration.", ("Linux process creation",)),
    Technique("T1049", "System Network Connections Discovery", "ATT&CK", "discovery", ("process_creation",),
              "Listing of active sockets and connections.", ("Linux process creation",)),
    Technique("T1057", "Process Discovery", "ATT&CK", "discovery", ("process_creation",),
              "Full process listings.", ("Linux process creation",)),
    Technique("T1046", "Network Service Discovery", "ATT&CK", "discovery", ("process_creation",),
              "Port-scanning utilities.", ("Linux process creation",)),
    Technique("T1083", "File and Directory Discovery", "ATT&CK", "discovery", ("process_creation", "file_list"),
              "Recursive listing or searching of the file system.", ("Linux process creation", "agent sandbox logs")),
    Technique("T1053.003", "Scheduled Task/Job: Cron", "ATT&CK", "persistence", ("process_creation",),
              "Crontab installed or replaced from a file or stdin.", ("Linux process creation",)),
    Technique("T1543.002", "Create or Modify System Process: Systemd Service", "ATT&CK", "persistence",
              ("process_creation",), "Unit enabled or created outside configuration management.",
              ("Linux process creation",)),
    Technique("T1136.001", "Create Account: Local Account", "ATT&CK", "persistence", ("process_creation",),
              "Local user creation utilities.", ("Linux process creation",)),
    Technique("T1098.004", "Account Manipulation: SSH Authorized Keys", "ATT&CK", "persistence",
              ("process_creation",), "Shell writes to authorized_keys files.", ("Linux process creation",)),
    Technique("T1070.003", "Indicator Removal: Clear Command History", "ATT&CK", "defense-evasion",
              ("process_creation",), "Shell history cleared or disabled.", ("Linux process creation",)),
    Technique("T1070.004", "Indicator Removal: File Deletion", "ATT&CK", "defense-evasion", ("process_creation",),
              "Secure-deletion utilities.", ("Linux process creation",)),
    Technique("T1222.002", "File and Directory Permissions Modification: Linux and Mac File and Directory "
              "Permissions Modification", "ATT&CK", "defense-evasion", ("process_creation",),
              "World-writable permission changes on sensitive paths.", ("Linux process creation",)),
    Technique("T1548.001", "Abuse Elevation Control Mechanism: Setuid and Setgid", "ATT&CK", "privilege-escalation",
              ("process_creation",), "Setuid/setgid bits added to files.", ("Linux process creation",)),
    Technique("T1562.001", "Impair Defenses: Disable or Modify Tools", "ATT&CK", "defense-evasion",
              ("process_creation",), "Security services or enforcement stopped.", ("Linux process creation",)),
    Technique("T1140", "Deobfuscate/Decode Files or Information", "ATT&CK", "defense-evasion",
              ("process_creation",), "Decoded content piped to an interpreter.", ("Linux process creation",)),
    Technique("T1027", "Obfuscated Files or Information", "ATT&CK", "defense-evasion", ("process_creation",),
              "Encoded command lines.", ("Linux process creation", "agent gateway logs")),
    Technique("T1105", "Ingress Tool Transfer", "ATT&CK", "command-and-control", ("process_creation", "http_request"),
              "Downloads written to temporary, executable locations.", ("Linux process creation",)),
    Technique("T1059.004", "Command and Scripting Interpreter: Unix Shell", "ATT&CK", "execution",
              ("process_creation",), "Shells spawned by unusual parents or with network redirections.",
              ("Linux process creation",)),
    Technique("T1059.001", "Command and Scripting Interpreter: PowerShell", "ATT&CK", "execution",
              ("tool_call",), "Encoded command flags passed to a scripting host.", ("agent gateway logs",)),
    Technique("T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow", "ATT&CK", "credential-access",
              ("process_creation",), "Reads of the shadow password file.", ("Linux process creation",)),
    Technique("T1552.001", "Unsecured Credentials: Credentials In Files", "ATT&CK", "credential-access",
              ("file_read",), "Reads of files that commonly hold credentials.", ("agent sandbox logs",)),
    Technique("T1552.004", "Unsecured Credentials: Private Keys", "ATT&CK", "credential-access",
              ("process_creation",), "Searches for or copies of private key files.", ("Linux process creation",)),
    Technique("T1560.001", "Archive Collected Data: Archive via Utility", "ATT&CK", "collection",
              ("process_creation",), "Archives of home or configuration directories.", ("Linux process creation",)),
    Technique("T1567", "Exfiltration Over Web Service", "ATT&CK", "exfiltration", ("http_request",),
              "Outbound web requests carrying sensitive data.", ("agent sandbox egress logs",)),
]


class TechniqueCatalog:
    def __init__(self, techniques: Iterable[Technique]):
        self._by_id: Dict[str, Technique] = {}
        for t in techniques:
            if t.technique_id in self._by_id:
                raise ValueError(f"duplicate technique {t.technique_id}")
            self._by_id[t.technique_id] = t

    def __contains__(self, technique_id: str) -> bool:
        return technique_id in self._by_id

    def __len__(self) -> int:
        return len(self._by_id)

    def get(self, technique_id: str) -> Technique:
        return self._by_id[technique_id]

    def find(self, technique_id: str) -> Optional[Technique]:
        return self._by_id.get(technique_id)

    def all(self, framework: Optional[str] = None) -> List[Technique]:
        return [t for t in self._by_id.values() if framework is None or t.framework == framework]

    def by_tactic(self) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for t in self._by_id.values():
            out.setdefault(t.tactic, []).append(t.technique_id)
        return out

    def from_tag(self, tag: str) -> Optional[Technique]:
        tag = tag.lower()
        for t in self._by_id.values():
            if t.sigma_tag == tag:
                return t
        return None


def default_catalog() -> TechniqueCatalog:
    return TechniqueCatalog(_DEFAULT)
