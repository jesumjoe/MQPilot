"""Step B4 (C2): Evidence x Criticality policy engine (E1 / E2 / E3).

Determines the evidence-based maximum automatic containment level from fused
multi-plane signals (strictly FR9-safe: reads plane names, Suricata SIDs,
actions, and campaign classification only; never reads or emits raw payload text).

Effective automatic ceiling = min(criticality_cap, evidence_max_level).
"""
import json
import os
from typing import Any, Dict, List, Optional, Set

EVIDENCE_CFG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence_policy_config.json")


def load_evidence_policy_config(path: Optional[str] = None) -> Dict[str, Any]:
    cfg_path = path or EVIDENCE_CFG_PATH
    with open(cfg_path, "r", encoding="utf-8") as cf:
        return json.load(cf)


class EvidencePolicyEngine:
    """Evaluates fused device or campaign events into E0/E1/E2/E3 ceilings."""

    def __init__(self, policy_cfg: Optional[Dict[str, Any]] = None) -> None:
        self.cfg = dict(policy_cfg) if policy_cfg is not None else load_evidence_policy_config()
        self.aliases: Dict[str, str] = {
            str(k).strip().lower(): str(v).strip().lower()
            for k, v in (self.cfg.get("plane_aliases") or {}).items()
        }
        self.independent_planes: Set[str] = {
            self._canonical_plane(p) for p in (self.cfg.get("independent_planes") or [])
        }
        self.strong_planes: Set[str] = {
            self._canonical_plane(p) for p in (self.cfg.get("strong_planes") or [])
        }
        self.strong_sids: Set[int] = {int(s) for s in (self.cfg.get("strong_signature_sids") or [])}
        self.tiers: Dict[str, Dict[str, Any]] = dict(self.cfg.get("tiers") or {})

    def _canonical_plane(self, plane: str) -> str:
        norm = str(plane).strip().lower()
        return self.aliases.get(norm, norm)

    def _has_strong_signature(self, event: Dict[str, Any]) -> bool:
        """Check whether Suricata signature evidence contains a drop-class SID or blocked/drop action."""
        ev_list = event.get("evidence")
        if not isinstance(ev_list, list):
            return False
        for item in ev_list:
            if not isinstance(item, dict):
                continue
            sid = item.get("sid") or item.get("signature_id")
            if sid is not None:
                try:
                    if int(sid) in self.strong_sids:
                        return True
                except (TypeError, ValueError):
                    pass
            action = str(item.get("action", "")).strip().lower()
            if action in ("drop", "blocked"):
                return True
        return False

    def evaluate(self, event: Dict[str, Any], criticality_cap: int) -> Dict[str, Any]:
        """Return evidence tier (E0-E3), evidence_max_level, and effective_max_level."""
        cap = max(0, min(4, int(criticality_cap)))
        raw_planes = list(event.get("planes_triggered") or [])
        is_campaign = (
            str(event.get("classification", "")).strip().upper() == "CAMPAIGN_COORDINATED"
            or "campaign" in {self._canonical_plane(p) for p in raw_planes}
        )

        # Canonicalize and deduplicate planes before counting (prevents alias double-counting)
        canonical_seen: List[str] = []
        seen_set: Set[str] = set()
        for p in raw_planes:
            cp = self._canonical_plane(p)
            if cp and cp not in seen_set and (not self.independent_planes or cp in self.independent_planes):
                seen_set.add(cp)
                canonical_seen.append(cp)
        if is_campaign and "campaign" not in seen_set:
            seen_set.add("campaign")
            canonical_seen.append("campaign")

        n_planes = len(canonical_seen)
        has_strong_plane = bool(seen_set & self.strong_planes)
        has_strong_sig = ("signature" in seen_set) and self._has_strong_signature(event)
        strong_signal = has_strong_plane or has_strong_sig or is_campaign

        e1_cfg = self.tiers.get("E1", {"min_planes": 1, "max_level": 1})
        e2_cfg = self.tiers.get("E2", {"min_planes": 2, "max_level": 2})
        e3_cfg = self.tiers.get("E3", {"min_planes": 2, "requires_strong_or_campaign": True, "max_level": 4})

        e1_min = int(e1_cfg.get("min_planes", 1))
        e1_max = int(e1_cfg.get("max_level", 1))
        e2_min = int(e2_cfg.get("min_planes", 2))
        e2_max = int(e2_cfg.get("max_level", 2))
        e3_min = int(e3_cfg.get("min_planes", 2))
        e3_max = int(e3_cfg.get("max_level", 4))
        e3_req_strong = bool(e3_cfg.get("requires_strong_or_campaign", True))

        if n_planes < e1_min and not is_campaign:
            tier = "E0"
            ev_max = 0
            reason = "no_triggered_planes"
        elif is_campaign or (n_planes >= e3_min and (strong_signal or not e3_req_strong)):
            tier = "E3"
            ev_max = e3_max
            reason = (
                "campaign_coordinated_E3"
                if is_campaign
                else f"multi_plane_with_strong_signal_E3(planes={n_planes})"
            )
        elif n_planes >= e2_min:
            tier = "E2"
            ev_max = e2_max
            reason = f"multi_plane_non_strong_E2(planes={n_planes})"
        else:
            tier = "E1"
            ev_max = e1_max
            reason = f"single_plane_only_E1(plane={canonical_seen[0]})"

        effective_max = min(cap, ev_max)
        return {
            "evidence_tier": tier,
            "triggered_planes": canonical_seen,
            "strong_signal": bool(strong_signal),
            "evidence_max_level": ev_max,
            "criticality_cap": cap,
            "effective_max_level": effective_max,
            "reason": reason,
        }
