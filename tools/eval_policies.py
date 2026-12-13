"""Step B1 (C5): Uniform containment policy interface implementing baselines P0-P4."""
from dataclasses import dataclass
import json
import os
from typing import Any, Callable, Dict, Optional

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRIT_CFG_PATH = os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json")


@dataclass
class PolicyDecision:
    policy_id: str
    device_id: str
    target_level: int
    cap_enforced: bool
    cap_violation: bool
    reason: str


class ContainmentPolicy:
    """Base uniform interface for policies P0-P4."""

    policy_id: str = "BASE"

    def __init__(self, criticality_cfg: Optional[Dict[str, Any]] = None) -> None:
        if criticality_cfg is not None:
            self.crit_cfg = criticality_cfg
        else:
            with open(CRIT_CFG_PATH, "r", encoding="utf-8") as cf:
                self.crit_cfg = json.load(cf)

    def get_cap(self, device_id: str) -> int:
        return int(self.crit_cfg.get("devices", {}).get(device_id, {}).get("max_auto_level", 2))

    def select_level(
        self,
        device_id: str,
        fused_event: Dict[str, Any],
        current_level: int = 0,
        clean_streak: int = 0,
        preview_selector: Optional[Callable[..., int]] = None,
        evidence_tier_cap: Optional[Callable[..., int]] = None,
    ) -> PolicyDecision:
        raise NotImplementedError


class P0StaticIsolate(ContainmentPolicy):
    """P0: Static isolate-on-any-alert (L4 on any triggered plane, uncapped)."""

    policy_id = "P0_static_isolate"

    def select_level(self, device_id, fused_event, current_level=0, clean_streak=0, preview_selector=None, evidence_tier_cap=None) -> PolicyDecision:
        planes = fused_event.get("planes_triggered", [])
        cap = self.get_cap(device_id)
        if planes:
            return PolicyDecision(self.policy_id, device_id, 4, False, 4 > cap, "static_isolate_on_any_alert")
        return PolicyDecision(self.policy_id, device_id, current_level, False, current_level > cap, "no_alert_hold")


class P1RateLimitOnly(ContainmentPolicy):
    """P1: Rate-limit-only (L1 on any triggered plane, never exceeds L1)."""

    policy_id = "P1_rate_limit_only"

    def select_level(self, device_id, fused_event, current_level=0, clean_streak=0, preview_selector=None, evidence_tier_cap=None) -> PolicyDecision:
        planes = fused_event.get("planes_triggered", [])
        if planes:
            return PolicyDecision(self.policy_id, device_id, 1, False, False, "rate_limit_only_l1")
        if current_level > 0 and clean_streak >= 3:
            return PolicyDecision(self.policy_id, device_id, 0, False, False, "clean_relax_l0")
        return PolicyDecision(self.policy_id, device_id, current_level, False, False, "hold")


class P2SignatureOnlyDrop(ContainmentPolicy):
    """P2: Signature-only drop (L4 strictly when Suricata 'signature' plane triggers)."""

    policy_id = "P2_signature_only_drop"

    def select_level(self, device_id, fused_event, current_level=0, clean_streak=0, preview_selector=None, evidence_tier_cap=None) -> PolicyDecision:
        planes = fused_event.get("planes_triggered", [])
        cap = self.get_cap(device_id)
        if "signature" in planes:
            return PolicyDecision(self.policy_id, device_id, 4, False, 4 > cap, "signature_plane_drop")
        return PolicyDecision(self.policy_id, device_id, 0, False, False, "no_signature_alert")


class P3AdaptiveUncapped(ContainmentPolicy):
    """P3: Adaptive verify-and-relax with criticality caps disabled (ablation)."""

    policy_id = "P3_adaptive_uncapped"

    def select_level(self, device_id, fused_event, current_level=0, clean_streak=0, preview_selector=None, evidence_tier_cap=None) -> PolicyDecision:
        planes = fused_event.get("planes_triggered", [])
        conf = float(fused_event.get("confidence", 0.0))
        cap = self.get_cap(device_id)
        if planes and conf >= 0.70:
            nxt = min(4, current_level + 1)
            return PolicyDecision(self.policy_id, device_id, nxt, False, nxt > cap, "adaptive_escalate_uncapped")
        if current_level > 0 and clean_streak >= 3:
            nxt = max(0, current_level - 1)
            return PolicyDecision(self.policy_id, device_id, nxt, False, nxt > cap, "adaptive_relax")
        return PolicyDecision(self.policy_id, device_id, current_level, False, current_level > cap, "hold")


class P4FullSystem(ContainmentPolicy):
    """P4: Criticality-capped adaptive system with clean hooks for B3 (preview) & B4 (evidence x criticality)."""

    policy_id = "P4_full_system"

    def select_level(self, device_id, fused_event, current_level=0, clean_streak=0, preview_selector=None, evidence_tier_cap=None) -> PolicyDecision:
        planes = fused_event.get("planes_triggered", [])
        conf = float(fused_event.get("confidence", 0.0))
        cap = self.get_cap(device_id)
        if planes and conf >= 0.70:
            ev_cap = int(evidence_tier_cap(fused_event, cap)) if evidence_tier_cap is not None else cap
            hard_limit = min(cap, ev_cap)
            if preview_selector is not None:
                proposed = int(preview_selector(device_id, fused_event, hard_limit))
            else:
                proposed = current_level + 1
            bounded = min(hard_limit, max(0, proposed))
            cap_enforced = proposed > cap
            return PolicyDecision(self.policy_id, device_id, bounded, cap_enforced, False, "p4_capped_adaptive")
        if current_level > 0 and clean_streak >= 3:
            return PolicyDecision(self.policy_id, device_id, max(0, current_level - 1), False, False, "p4_verify_relax")
        return PolicyDecision(self.policy_id, device_id, min(cap, current_level), False, False, "hold")


def build_all_policies(criticality_cfg: Optional[Dict[str, Any]] = None) -> Dict[str, ContainmentPolicy]:
    return {
        "P0": P0StaticIsolate(criticality_cfg),
        "P1": P1RateLimitOnly(criticality_cfg),
        "P2": P2SignatureOnlyDrop(criticality_cfg),
        "P3": P3AdaptiveUncapped(criticality_cfg),
        "P4": P4FullSystem(criticality_cfg),
    }
