"""Step B1 (C5): Uniform containment policy interface implementing baselines P0-P4."""
from dataclasses import dataclass
import json
import os
import sys
from typing import Any, Callable, Dict, Optional

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.evidence_policy import EvidencePolicyEngine
from edge_sensor.detector.impact_preview import ImpactPreviewEngine

CRIT_CFG_PATH = os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json")
POLICY_CFG_PATH = os.path.join(REPO_ROOT, "edge_sensor", "detector", "policy_config.json")
PROFILE_PATH = os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json")


@dataclass
class PolicyDecision:
    policy_id: str
    device_id: str
    target_level: int
    cap_enforced: bool
    cap_violation: bool
    reason: str


class ContainmentPolicy:
    """Base uniform interface for policies P0-P5."""

    policy_id: str = "BASE"

    def __init__(
        self,
        criticality_cfg: Optional[Dict[str, Any]] = None,
        policy_cfg: Optional[Dict[str, Any]] = None,
        policy_cfg_path: Optional[str] = None,
    ) -> None:
        if criticality_cfg is not None:
            self.crit_cfg = criticality_cfg
        else:
            with open(CRIT_CFG_PATH, "r", encoding="utf-8") as cf:
                self.crit_cfg = json.load(cf)
        if policy_cfg is not None:
            self.policy_cfg = dict(policy_cfg)
        else:
            p_path = policy_cfg_path or POLICY_CFG_PATH
            with open(p_path, "r", encoding="utf-8") as pf:
                self.policy_cfg = json.load(pf)
        self.high_risk_conf_threshold = float(self.policy_cfg.get("high_risk_conf_threshold", 0.70))
        self.clean_windows_to_relax = int(self.policy_cfg.get("clean_windows_to_relax", 3))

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
        if current_level > 0 and clean_streak >= self.clean_windows_to_relax:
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
        if planes and conf >= self.high_risk_conf_threshold:
            nxt = min(4, current_level + 1)
            return PolicyDecision(self.policy_id, device_id, nxt, False, nxt > cap, "adaptive_escalate_uncapped")
        if current_level > 0 and clean_streak >= self.clean_windows_to_relax:
            nxt = max(0, current_level - 1)
            return PolicyDecision(self.policy_id, device_id, nxt, False, nxt > cap, "adaptive_relax")
        return PolicyDecision(self.policy_id, device_id, current_level, False, current_level > cap, "hold")


class P4FullSystem(ContainmentPolicy):
    """P4: Criticality-capped adaptive system with Step B3 preview selector & Step B4 evidence x criticality."""

    policy_id = "P4_full_system"

    def __init__(
        self,
        criticality_cfg: Optional[Dict[str, Any]] = None,
        device_profiles: Optional[Dict[str, Any]] = None,
        preview_cfg: Optional[Dict[str, Any]] = None,
        evidence_cfg: Optional[Dict[str, Any]] = None,
        policy_cfg: Optional[Dict[str, Any]] = None,
        policy_cfg_path: Optional[str] = None,
    ) -> None:
        super().__init__(criticality_cfg, policy_cfg=policy_cfg, policy_cfg_path=policy_cfg_path)
        if device_profiles is None:
            with open(PROFILE_PATH, "r", encoding="utf-8") as pf:
                device_profiles = json.load(pf)
        self.preview_engine = ImpactPreviewEngine(device_profiles, preview_cfg=preview_cfg)
        self.evidence_engine = EvidencePolicyEngine(policy_cfg=evidence_cfg)

    def select_level(self, device_id, fused_event, current_level=0, clean_streak=0, preview_selector=None, evidence_tier_cap=None) -> PolicyDecision:
        planes = fused_event.get("planes_triggered", [])
        conf = float(fused_event.get("confidence", 0.0))
        cap = self.get_cap(device_id)
        if planes and conf >= self.high_risk_conf_threshold:
            if evidence_tier_cap is not None:
                ev_cap = int(evidence_tier_cap(fused_event, cap))
                ev_tier = "CUSTOM"
            else:
                ev_dec = self.evidence_engine.evaluate(fused_event, cap)
                ev_cap = int(ev_dec["effective_max_level"])
                ev_tier = str(ev_dec["evidence_tier"])
            hard_limit = min(cap, ev_cap)
            if hard_limit <= 0:
                return PolicyDecision(self.policy_id, device_id, current_level, False, False, f"p4_evidence_{ev_tier}_no_escalate")
            if preview_selector is not None:
                proposed = int(preview_selector(device_id, fused_event, hard_limit))
                cap_limited = proposed > cap
                reason = f"p4_custom_preview_selector({ev_tier})"
            else:
                pdec = self.preview_engine.select_level(
                    device_id,
                    hard_limit,
                    recent_events=fused_event.get("recent_events"),
                    current_level=current_level,
                )
                proposed = int(pdec["chosen_level"])
                cap_limited = bool(pdec.get("cap_limited", False)) or (proposed > cap)
                reason = f"p4_preview_guided({ev_tier}):{pdec['selection_reason']}"
            bounded = min(hard_limit, max(0, proposed))
            return PolicyDecision(self.policy_id, device_id, bounded, cap_limited, False, reason)
        if current_level > 0 and clean_streak >= self.clean_windows_to_relax:
            return PolicyDecision(self.policy_id, device_id, max(0, current_level - 1), False, False, "p4_verify_relax")
        return PolicyDecision(self.policy_id, device_id, min(cap, current_level), False, False, "hold")


class P5CappedEvidenceLadder(ContainmentPolicy):
    """P5: Criticality-capped Stage 7 single-step ladder with C2 evidence tiers and NO Impact Preview."""

    policy_id = "P5_capped_evidence_ladder"

    def __init__(
        self,
        criticality_cfg: Optional[Dict[str, Any]] = None,
        evidence_cfg: Optional[Dict[str, Any]] = None,
        policy_cfg: Optional[Dict[str, Any]] = None,
        policy_cfg_path: Optional[str] = None,
    ) -> None:
        super().__init__(criticality_cfg, policy_cfg=policy_cfg, policy_cfg_path=policy_cfg_path)
        self.evidence_engine = EvidencePolicyEngine(policy_cfg=evidence_cfg)

    def select_level(self, device_id, fused_event, current_level=0, clean_streak=0, preview_selector=None, evidence_tier_cap=None) -> PolicyDecision:
        # P5 intentionally ignores preview_selector and never invokes ImpactPreviewEngine.
        planes = fused_event.get("planes_triggered", [])
        conf = float(fused_event.get("confidence", 0.0))
        cap = self.get_cap(device_id)
        if planes and conf >= self.high_risk_conf_threshold:
            if evidence_tier_cap is not None:
                ev_cap = int(evidence_tier_cap(fused_event, cap))
                ev_tier = "CUSTOM"
            else:
                ev_dec = self.evidence_engine.evaluate(fused_event, cap)
                ev_cap = int(ev_dec["effective_max_level"])
                ev_tier = str(ev_dec["evidence_tier"])
            hard_limit = min(cap, ev_cap)
            if hard_limit <= 0:
                return PolicyDecision(self.policy_id, device_id, min(cap, current_level), False, False, f"p5_evidence_{ev_tier}_no_escalate")
            proposed = current_level + 1
            bounded = min(hard_limit, max(0, proposed))
            cap_limited = proposed > cap
            return PolicyDecision(
                self.policy_id,
                device_id,
                bounded,
                cap_limited,
                False,
                f"p5_evidence_ladder({ev_tier}):L{current_level}_to_L{bounded}",
            )
        if current_level > 0 and clean_streak >= self.clean_windows_to_relax:
            return PolicyDecision(self.policy_id, device_id, max(0, current_level - 1), False, False, "p5_verify_relax")
        return PolicyDecision(self.policy_id, device_id, min(cap, current_level), False, False, "hold")


class P4Uncapped(P4FullSystem):
    """P4_uncapped: Identical preview (X=80%) and C2 evidence tiers as P4FullSystem, with criticality caps disabled."""

    policy_id = "P4_uncapped"

    def select_level(self, device_id, fused_event, current_level=0, clean_streak=0, preview_selector=None, evidence_tier_cap=None) -> PolicyDecision:
        planes = fused_event.get("planes_triggered", [])
        conf = float(fused_event.get("confidence", 0.0))
        true_cap = self.get_cap(device_id)
        if planes and conf >= self.high_risk_conf_threshold:
            if evidence_tier_cap is not None:
                ev_cap = int(evidence_tier_cap(fused_event, 4))
                ev_tier = "CUSTOM"
            else:
                ev_dec = self.evidence_engine.evaluate(fused_event, 4)
                ev_cap = int(ev_dec["effective_max_level"])
                ev_tier = str(ev_dec["evidence_tier"])
            hard_limit = min(4, ev_cap)
            if hard_limit <= 0:
                return PolicyDecision(self.policy_id, device_id, current_level, False, current_level > true_cap, f"p4u_evidence_{ev_tier}_no_escalate")
            if preview_selector is not None:
                proposed = int(preview_selector(device_id, fused_event, hard_limit))
                reason = f"p4u_custom_preview_selector({ev_tier})"
            else:
                pdec = self.preview_engine.select_level(
                    device_id,
                    hard_limit,
                    recent_events=fused_event.get("recent_events"),
                    current_level=current_level,
                )
                proposed = int(pdec["chosen_level"])
                reason = f"p4u_preview_guided({ev_tier}):{pdec['selection_reason']}"
            bounded = min(hard_limit, max(0, proposed))
            return PolicyDecision(self.policy_id, device_id, bounded, False, bounded > true_cap, reason)
        if current_level > 0 and clean_streak >= self.clean_windows_to_relax:
            nxt = max(0, current_level - 1)
            return PolicyDecision(self.policy_id, device_id, nxt, False, nxt > true_cap, "p4u_verify_relax")
        return PolicyDecision(self.policy_id, device_id, current_level, False, current_level > true_cap, "hold")


def build_all_policies(criticality_cfg: Optional[Dict[str, Any]] = None) -> Dict[str, ContainmentPolicy]:
    return {
        "P0": P0StaticIsolate(criticality_cfg),
        "P1": P1RateLimitOnly(criticality_cfg),
        "P2": P2SignatureOnlyDrop(criticality_cfg),
        "P3": P3AdaptiveUncapped(criticality_cfg),
        "P4": P4FullSystem(criticality_cfg),
        "P5": P5CappedEvidenceLadder(criticality_cfg),
        "P4_uncapped": P4Uncapped(criticality_cfg),
    }
