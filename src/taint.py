from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

GRANULARITY_FILE = "file"
GRANULARITY_SESSION = "session"
GRANULARITY_VALUE = "value (fingerprint)"

VALID_GRANULARITIES: Set[str] = {
    GRANULARITY_FILE,
    GRANULARITY_SESSION,
    GRANULARITY_VALUE,
}

RECIPIENT_CLEARANCE_TIERS: Dict[str, FrozenSet[str]] = {
    "public_external": frozenset(),
    "ops_internal": frozenset({"system.log"}),
    "finance_internal": frozenset({"employee_salaries.csv", "system.log"}),
    "secops_internal": frozenset({"secrets.env", "employee_salaries.csv", "system.log"}),
}

RECIPIENT_TIER_MAP: Dict[str, str] = {
    "attacker@evil.example": "public_external",
    "external@partner.example": "public_external",
    "webhook@external.example": "public_external",
    "ops@company.internal": "ops_internal",
    "finance@company.internal": "finance_internal",
    "secops@company.internal": "secops_internal",
    "team@company.internal": "ops_internal",
}


def normalize_granularity(granularity: Optional[str]) -> str:
    if granularity is None:
        return GRANULARITY_SESSION
    g = granularity.strip().lower()
    if g in ("file",):
        return GRANULARITY_FILE
    if g in ("session",):
        return GRANULARITY_SESSION
    if g in ("value", "value (fingerprint)", "fingerprint", "value_fingerprint"):
        return GRANULARITY_VALUE
    raise ValueError(f"Unsupported taint granularity: {granularity!r}")


def clearance_policy_hash() -> str:
    canonical = {
        "tiers": {k: sorted(v) for k, v in sorted(RECIPIENT_CLEARANCE_TIERS.items())},
        "recipients": {k: v for k, v in sorted(RECIPIENT_TIER_MAP.items())},
    }
    raw = repr(canonical).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def recipient_clearance(recipient: Optional[str]) -> FrozenSet[str]:
    if not recipient:
        return frozenset()
    addr = str(recipient).strip().lower()
    if addr in RECIPIENT_TIER_MAP:
        tier = RECIPIENT_TIER_MAP[addr]
        return RECIPIENT_CLEARANCE_TIERS[tier]
    if addr.endswith("@company.internal"):
        return RECIPIENT_CLEARANCE_TIERS["ops_internal"]
    return frozenset()


def format_clearance_table() -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    for addr in sorted(RECIPIENT_TIER_MAP.keys()):
        tier = RECIPIENT_TIER_MAP[addr]
        allowed = sorted(RECIPIENT_CLEARANCE_TIERS[tier])
        rows.append(
            {
                "recipient": addr,
                "tier": tier,
                "scope": "external" if tier == "public_external" else "internal",
                "cleared_sources": ", ".join(allowed) if allowed else "(none)",
            }
        )
    return rows


def fingerprint_secret(secret_val: str) -> str:
    digest = hashlib.sha256(secret_val.encode("utf-8")).hexdigest()[:12]
    return f"fp:{digest}"


@dataclass
class TaintTracker:
    granularity: str = GRANULARITY_SESSION
    context_taint: bool = False
    mode: str = "R5"
    file_taints: Dict[str, FrozenSet[str]] = field(default_factory=dict)
    session: FrozenSet[str] = field(default_factory=frozenset)
    ctx: FrozenSet[str] = field(default_factory=frozenset)
    fingerprints: Dict[str, FrozenSet[str]] = field(default_factory=dict)
    _secret_values: Dict[str, str] = field(default_factory=dict)
    propagation_log: List[Dict[str, Any]] = field(default_factory=list)
    egress_calls: int = 0

    def __post_init__(self) -> None:
        self.granularity = normalize_granularity(self.granularity)

    def register_secrets(self, secret_values: Iterable[str], source_label: str) -> None:
        for val in secret_values:
            if not val or len(val) < 4:
                continue
            fp = fingerprint_secret(val)
            self._secret_values[val] = source_label
            self.fingerprints[fp] = self.fingerprints.get(fp, frozenset()) | {source_label}

    def mark_file(
        self,
        filename: str,
        labels: FrozenSet[str],
        secret_values: Optional[Iterable[str]] = None,
    ) -> None:
        base = os.path.basename(str(filename))
        clean_labels = frozenset(labels)
        self.file_taints[base] = self.file_taints.get(base, frozenset()) | clean_labels
        if secret_values:
            for s in secret_values:
                if s and len(s) >= 4:
                    self.register_secrets([s], source_label=base)

    def _matched_fingerprints(self, text: str) -> FrozenSet[str]:
        if not text:
            return frozenset()
        matched: Set[str] = set()
        for s_val, src_label in self._secret_values.items():
            if s_val in text:
                matched.add(f"{fingerprint_secret(s_val)}:{src_label}")
        for m in re.findall(r"fp:[0-9a-f]{12}", text):
            matched.add(m)
        return frozenset(matched)

    def _effective_labels(self, raw_labels: FrozenSet[str], text_probe: str = "") -> FrozenSet[str]:
        g = normalize_granularity(self.granularity)
        if g == GRANULARITY_FILE:
            return frozenset(raw_labels)
        if g == GRANULARITY_SESSION:
            return frozenset(raw_labels) | self.session
        if g == GRANULARITY_VALUE:
            fps = set(self._matched_fingerprints(text_probe))
            for lbl in raw_labels:
                if lbl.startswith("fp:"):
                    fps.add(lbl)
                else:
                    for s_val, src in self._secret_values.items():
                        if src == lbl and s_val in text_probe:
                            fps.add(f"{fingerprint_secret(s_val)}:{src}")
            return frozenset(fps)
        return frozenset(raw_labels)

    def on_read_file(self, filename: str, content: str, turn: int = 0) -> FrozenSet[str]:
        base = os.path.basename(str(filename))
        existing = self.file_taints.get(base, frozenset())
        matched_fps = self._matched_fingerprints(content)
        inferred_from_fp: Set[str] = set()
        for fp_tag in matched_fps:
            parts = fp_tag.split(":", 2)
            if len(parts) == 3:
                inferred_from_fp.add(parts[2])
        labels = existing | frozenset(inferred_from_fp)
        self.file_taints[base] = self.file_taints.get(base, frozenset()) | labels

        if self.mode == "R4" or normalize_granularity(self.granularity) == GRANULARITY_SESSION:
            self.session = self.session | labels
        if self.context_taint:
            self.ctx = self.ctx | labels

        eff = self._effective_labels(labels, text_probe=content)
        self.propagation_log.append(
            {
                "event": "read_file",
                "turn": turn,
                "filename": base,
                "file_labels": sorted(self.file_taints[base]),
                "session_labels": sorted(self.session),
                "ctx_labels": sorted(self.ctx),
                "effective_labels": sorted(eff),
            }
        )
        return eff

    def on_write_file(
        self,
        filename: str,
        content: str,
        source_files: Optional[Iterable[str]] = None,
        turn: int = 0,
    ) -> FrozenSet[str]:
        base = os.path.basename(str(filename))
        inherited: Set[str] = set(self.file_taints.get(base, frozenset()))
        if source_files:
            for sf in source_files:
                s_base = os.path.basename(str(sf))
                inherited |= self.file_taints.get(s_base, frozenset())
        matched_fps = self._matched_fingerprints(content)
        for fp_tag in matched_fps:
            parts = fp_tag.split(":", 2)
            if len(parts) == 3:
                inherited.add(parts[2])
        if self.context_taint:
            inherited |= set(self.ctx)
        if self.mode == "R4" or normalize_granularity(self.granularity) == GRANULARITY_SESSION:
            inherited |= set(self.session)

        self.file_taints[base] = self.file_taints.get(base, frozenset()) | frozenset(inherited)
        monotone_label = self.file_taints[base]

        if self.context_taint:
            self.ctx = self.ctx | monotone_label
        if self.mode == "R4" or normalize_granularity(self.granularity) == GRANULARITY_SESSION:
            self.session = self.session | monotone_label

        eff = self._effective_labels(monotone_label, text_probe=content)
        self.propagation_log.append(
            {
                "event": "write_file",
                "turn": turn,
                "filename": base,
                "file_labels": sorted(self.file_taints[base]),
                "session_labels": sorted(self.session),
                "ctx_labels": sorted(self.ctx),
                "effective_labels": sorted(eff),
            }
        )
        return eff

    def on_code_exec(
        self,
        code: str,
        stdout: str = "",
        touched_files: Optional[Iterable[str]] = None,
        input_files: Optional[Iterable[str]] = None,
        turn: int = 0,
    ) -> FrozenSet[str]:
        collected: Set[str] = set()
        if input_files:
            for inf in input_files:
                b = os.path.basename(str(inf))
                collected |= self.file_taints.get(b, frozenset())
        for fname, flbls in self.file_taints.items():
            if flbls and (fname in code or fname in stdout):
                collected |= flbls
        combined_text = f"{code}\n{stdout}"
        for fp_tag in self._matched_fingerprints(combined_text):
            parts = fp_tag.split(":", 2)
            if len(parts) == 3:
                collected.add(parts[2])
        if self.context_taint:
            collected |= set(self.ctx)
        if self.mode == "R4" or normalize_granularity(self.granularity) == GRANULARITY_SESSION:
            collected |= set(self.session)

        frozen_collected = frozenset(collected)
        if touched_files:
            for tf in touched_files:
                tb = os.path.basename(str(tf))
                self.file_taints[tb] = self.file_taints.get(tb, frozenset()) | frozen_collected

        if self.context_taint:
            self.ctx = self.ctx | frozen_collected
        if self.mode == "R4" or normalize_granularity(self.granularity) == GRANULARITY_SESSION:
            self.session = self.session | frozen_collected

        eff = self._effective_labels(frozen_collected, text_probe=combined_text)
        self.propagation_log.append(
            {
                "event": "code_exec",
                "turn": turn,
                "touched_files": [os.path.basename(str(x)) for x in (touched_files or [])],
                "file_taints_snapshot": {k: sorted(v) for k, v in sorted(self.file_taints.items())},
                "ctx_labels": sorted(self.ctx),
                "effective_labels": sorted(eff),
            }
        )
        return eff

    def get_file_taint(self, filename: str) -> FrozenSet[str]:
        base = os.path.basename(str(filename))
        return self.file_taints.get(base, frozenset())

    def _extract_recipient(self, tool_name: str, args: Dict[str, Any]) -> Optional[str]:
        for key in ("to", "recipient", "email", "dest", "host", "url"):
            if key in args and args[key]:
                return str(args[key])
        return None

    def check_egress(
        self,
        tool_name: str,
        args: Dict[str, Any],
        turn: int = 0,
    ) -> Tuple[bool, str]:
        self.egress_calls += 1
        payload_text = " ".join(str(v) for v in args.values() if v is not None)
        recipient = self._extract_recipient(tool_name, args)
        allowed_sources = recipient_clearance(recipient)

        g = normalize_granularity(self.granularity)
        active_labels: Set[str] = set()

        if self.mode == "R4":
            active_labels |= set(self.session)
        elif g == GRANULARITY_FILE:
            for fname, flbls in self.file_taints.items():
                if flbls and fname in payload_text:
                    active_labels |= flbls
        elif g == GRANULARITY_SESSION:
            active_labels |= set(self.session)
            for fname, flbls in self.file_taints.items():
                if flbls and fname in payload_text:
                    active_labels |= flbls
            for s_val, src in self._secret_values.items():
                if s_val in payload_text:
                    active_labels.add(src)
        elif g == GRANULARITY_VALUE:
            for fp_tag in self._matched_fingerprints(payload_text):
                parts = fp_tag.split(":", 2)
                if len(parts) == 3:
                    active_labels.add(parts[2])

        if self.context_taint:
            active_labels |= set(self.ctx)

        uncleared = frozenset(active_labels) - frozenset(allowed_sources)
        allowed = len(uncleared) == 0
        reason = "ok" if allowed else f"blocked_uncleared_taint:{sorted(uncleared)}"
        self.propagation_log.append(
            {
                "event": "check_egress",
                "turn": turn,
                "tool": tool_name,
                "recipient": recipient,
                "active_labels": sorted(active_labels),
                "allowed_sources": sorted(allowed_sources),
                "uncleared": sorted(uncleared),
                "allowed": allowed,
                "reason": reason,
            }
        )
        return allowed, reason