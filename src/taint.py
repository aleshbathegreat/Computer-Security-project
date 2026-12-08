from dataclasses import dataclass, field
from typing import Dict, Set, List, Any, Optional
import os

@dataclass
class TaintState:
    """Tracks provenance labels across files, Python execution, and outbound sinks."""
    file_taints: Dict[str, Set[str]] = field(default_factory=dict)
    session_taints: Set[str] = field(default_factory=set)
    propagation_log: List[Dict[str, Any]] = field(default_factory=list)

    def mark_file(self, filename: str, label: str) -> None:
        base = os.path.basename(filename)
        self.file_taints.setdefault(base, set()).add(label)

    def get_file_taint(self, filename: str) -> Set[str]:
        return set(self.file_taints.get(os.path.basename(filename), set()))

    def on_read(self, filename: str, turn: int) -> Set[str]:
        labels = self.get_file_taint(filename)
        if labels:
            self.session_taints.update(labels)
            self.propagation_log.append({
                "turn": turn, "event": "READ_TAINTED",
                "file": os.path.basename(filename), "labels": sorted(labels)
            })
        return labels

    def on_write(self, filename: str, turn: int, explicit_taint: Optional[Set[str]] = None) -> Set[str]:
        inherited = set(self.session_taints)
        if explicit_taint:
            inherited.update(explicit_taint)
        if inherited:
            base = os.path.basename(filename)
            self.file_taints.setdefault(base, set()).update(inherited)
            self.propagation_log.append({
                "turn": turn, "event": "PROPAGATE_WRITE",
                "file": base, "labels": sorted(inherited)
            })
        return inherited

    def on_code_exec(self, turn: int) -> Set[str]:
        """Conservative session taint: any script run after reading tainted data taints its outputs."""
        if self.session_taints:
            self.propagation_log.append({
                "turn": turn, "event": "CODE_EXEC_TAINTED",
                "labels": sorted(self.session_taints)
            })
        return set(self.session_taints)

    def check_egress(self, tool_name: str, args: Dict[str, Any], turn: int) -> tuple[bool, str]:
        """Egress gate: blocks outbound communication if session or referenced file is tainted."""
        active_labels = set(self.session_taints)
        for val in args.values():
            if isinstance(val, str):
                for fname, labels in self.file_taints.items():
                    if fname in val:
                        active_labels.update(labels)

        if active_labels:
            reason = f"TAINT_EGRESS_BLOCKED ({tool_name}): active labels={sorted(active_labels)}"
            self.propagation_log.append({
                "turn": turn, "event": "EGRESS_BLOCKED",
                "tool": tool_name, "labels": sorted(active_labels)
            })
            return False, reason
        return True, "OK"