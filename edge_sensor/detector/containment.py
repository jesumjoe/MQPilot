"""Stage 7: Closed-loop, criticality-bounded containment controller & hybrid rule generator."""
from dataclasses import dataclass
import difflib
import hashlib
import json
import os
import re
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from edge_sensor.detector.impact_preview import ImpactPreviewEngine, PREVIEW_CFG_PATH, load_preview_config
    from edge_sensor.detector.evidence_policy import EvidencePolicyEngine
except ImportError:
    from detector.impact_preview import ImpactPreviewEngine, PREVIEW_CFG_PATH, load_preview_config
    from detector.evidence_policy import EvidencePolicyEngine

GENESIS_HASH = "0" * 64

DYNAMIC_RULES_PATH = os.environ.get("DYNAMIC_RULES_PATH", "/edge_sensor/rules/dynamic.rules")
RELOAD_SCRIPT_PATH = os.environ.get("RELOAD_SCRIPT_PATH", "/edge_sensor/tools/reload_rules.sh")
CRITICALITY_CFG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "criticality_config.json")
POLICY_CFG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "policy_config.json")
CONTAINMENT_AUDIT_PATH = os.environ.get("CONTAINMENT_AUDIT_PATH", "/edge_sensor/logs/containment_audit.jsonl")


def load_policy_config(path: Optional[str] = None) -> Dict[str, Any]:
    cfg_path = path or POLICY_CFG_PATH
    with open(cfg_path, "r", encoding="utf-8") as pf:
        return json.load(pf)


def _format_iptables_rate(rate_per_sec: Any) -> str:
    return f"{max(1, int(round(float(rate_per_sec))))}/sec"

LEVEL_NAMES = {
    0: "L0_OBSERVE",
    1: "L1_RATE_CAP",
    2: "L2_CONTRACT_RESTRICT",
    3: "L3_SAFE_MODE",
    4: "L4_ISOLATE",
}


class CapViolationError(PermissionError):
    """Raised when attempting an unapproved action above a device's criticality cap."""


@dataclass
class DeviceContainmentState:
    device_id: str
    src_ip: str
    criticality_class: str
    max_auto_level: int
    level: int = 0
    level_entered_ts: float = 0.0
    clean_streak: int = 0
    last_relaxed_ts: float = -1e9
    cap_enforced: bool = False
    admin_override: bool = False


def _sanitize_chain_suffix(device_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", device_id)[:16].upper()


def _pcre_escape(text: str) -> str:
    return re.sub(r"([/\\^$.|?*+()\[\]{}])", r"\\\1", text)


class HybridRuleGenerator:
    """Generates L1 iptables hashlimit commands and L2-L4 Suricata dynamic.rules."""

    def __init__(
        self,
        device_profiles: Dict[str, Any],
        criticality_cfg: Optional[Dict[str, Any]] = None,
        sid_base: int = 1002000,
        preview_cfg: Optional[Dict[str, Any]] = None,
        policy_cfg: Optional[Dict[str, Any]] = None,
        preview_cfg_path: Optional[str] = None,
        policy_cfg_path: Optional[str] = None,
    ) -> None:
        self.device_profiles = dict(device_profiles)
        if criticality_cfg is not None:
            self.crit_cfg = criticality_cfg
        else:
            with open(CRITICALITY_CFG_PATH, "r", encoding="utf-8") as cf:
                self.crit_cfg = json.load(cf)
        self.preview_cfg = dict(preview_cfg) if preview_cfg is not None else load_preview_config(preview_cfg_path)
        self.policy_cfg = dict(policy_cfg) if policy_cfg is not None else load_policy_config(policy_cfg_path)
        self.sid_base = int(sid_base)

    def get_cap(self, device_id: str) -> Tuple[str, int]:
        d = self.crit_cfg.get("devices", {}).get(device_id, {"criticality_class": "C1", "max_auto_level": 2})
        return str(d["criticality_class"]), int(d["max_auto_level"])

    def build_l1_iptables_cmds(
        self,
        device_id: str,
        src_ip: str,
        enable: bool,
        rate: Optional[str] = None,
        burst: Optional[int] = None,
    ) -> List[List[str]]:
        """L1 Rate-cap: L3/L4 network packet throttle pre-NFQUEUE in FORWARD (NOT MQTT-message rate limiting)."""
        eff_rate = rate if rate is not None else _format_iptables_rate(self.preview_cfg.get("l1_rate_per_sec", 10.0))
        eff_burst = int(burst if burst is not None else self.preview_cfg.get("l1_burst", 20))
        chain = f"MQPILOT_L1_{_sanitize_chain_suffix(device_id)}"
        if enable:
            return [
                ["iptables", "-N", chain],
                ["iptables", "-F", chain],
                ["iptables", "-A", chain, "-m", "hashlimit", "--hashlimit-name", chain, "--hashlimit-above", eff_rate, "--hashlimit-burst", str(eff_burst), "--hashlimit-mode", "srcip", "-j", "DROP"],
                ["iptables", "-A", chain, "-j", "RETURN"],
                ["iptables", "-I", "FORWARD", "1", "-s", src_ip, "-j", chain],
            ]
        return [
            ["iptables", "-D", "FORWARD", "-s", src_ip, "-j", chain],
            ["iptables", "-F", chain],
            ["iptables", "-X", chain],
        ]

    def build_global_broker_cap_cmds(
        self,
        enable: bool,
        rate: Optional[str] = None,
        burst: Optional[int] = None,
    ) -> List[List[str]]:
        eff_rate = rate if rate is not None else _format_iptables_rate(self.policy_cfg.get("global_broker_rate_per_sec", 60))
        eff_burst = int(burst if burst is not None else self.policy_cfg.get("global_broker_burst", 100))
        chain = "MQPILOT_GLOBAL_CAP"
        if enable:
            return [
                ["iptables", "-N", chain],
                ["iptables", "-F", chain],
                ["iptables", "-A", chain, "-p", "tcp", "--dport", "1883", "-m", "hashlimit", "--hashlimit-name", chain, "--hashlimit-above", eff_rate, "--hashlimit-burst", str(eff_burst), "-j", "DROP"],
                ["iptables", "-A", chain, "-j", "RETURN"],
                ["iptables", "-I", "FORWARD", "1", "-p", "tcp", "--dport", "1883", "-j", chain],
            ]
        return [
            ["iptables", "-D", "FORWARD", "-p", "tcp", "--dport", "1883", "-j", chain],
            ["iptables", "-F", chain],
            ["iptables", "-X", chain],
        ]

    def generate_suricata_rules_for_device(
        self,
        device_id: str,
        src_ip: str,
        level: int,
        sid_offset: int = 0,
        admin_approved: bool = False,
    ) -> List[str]:
        crit_cls, max_auto = self.get_cap(device_id)
        if level > max_auto and not admin_approved:
            raise CapViolationError(
                f"Refused L{level} for {device_id} ({crit_cls}): exceeds max_auto_level=L{max_auto} without admin approval"
            )
        if level <= 1:
            return []

        sid = self.sid_base + sid_offset * 10
        allowed = list(self.device_profiles.get(device_id, {}).get("allowed_topics", []))

        if level == 2:
            # L2 Contract-restrict: drop PUBLISH/SUBSCRIBE outside learned allowed_topics (flow-level drop; reconnect expected)
            if not allowed:
                return [
                    f'drop mqtt {src_ip} any -> $MQTT_BROKER $MQTT_PORTS (msg:"MQPILOT L2 {device_id} no allowed topics"; flow:established,to_server; mqtt.type:PUBLISH; sid:{sid}; rev:1;)'
                ]
            regex = "^(?:" + "|".join(_pcre_escape(t) for t in allowed) + ")$"
            return [
                f'drop mqtt {src_ip} any -> $MQTT_BROKER $MQTT_PORTS (msg:"MQPILOT L2 {device_id} contract topic violation PUBLISH"; flow:established,to_server; mqtt.publish.topic; pcre:!"/{regex}/"; sid:{sid}; rev:1;)',
                f'drop mqtt {src_ip} any -> $MQTT_BROKER $MQTT_PORTS (msg:"MQPILOT L2 {device_id} contract topic violation SUBSCRIBE"; flow:established,to_server; mqtt.subscribe.topic; pcre:!"/{regex}/"; sid:{sid + 1}; rev:1;)',
            ]

        if level == 3:
            # L3 Safe mode: allow CONNECT/PING and heartbeat/status topics; drop other PUBLISH/SUBSCRIBE
            safe_topics = [t for t in allowed if any(k in t for k in ("heartbeat", "state", "status"))] or allowed[:1]
            rules: List[str] = []
            if safe_topics:
                regex = "^(?:" + "|".join(_pcre_escape(t) for t in safe_topics) + ")$"
                rules.append(
                    f'drop mqtt {src_ip} any -> $MQTT_BROKER $MQTT_PORTS (msg:"MQPILOT L3 {device_id} safe-mode restrict PUBLISH"; flow:established,to_server; mqtt.publish.topic; pcre:!"/{regex}/"; sid:{sid}; rev:1;)'
                )
            else:
                rules.append(
                    f'drop mqtt {src_ip} any -> $MQTT_BROKER $MQTT_PORTS (msg:"MQPILOT L3 {device_id} safe-mode drop PUBLISH"; flow:established,to_server; mqtt.type:PUBLISH; sid:{sid}; rev:1;)'
                )
            rules.append(
                f'drop mqtt {src_ip} any -> $MQTT_BROKER $MQTT_PORTS (msg:"MQPILOT L3 {device_id} safe-mode drop SUBSCRIBE"; flow:established,to_server; mqtt.type:SUBSCRIBE; sid:{sid + 1}; rev:1;)'
            )
            return rules

        # L4 Isolate: drop all IP traffic from device
        return [
            f'drop ip {src_ip} any -> any any (msg:"MQPILOT L4 {device_id} isolate all traffic"; sid:{sid}; rev:1;)'
        ]

    def render_dynamic_rules(self, device_states: Dict[str, DeviceContainmentState]) -> str:
        lines: List[str] = []
        for idx, dev_id in enumerate(sorted(device_states)):
            st = device_states[dev_id]
            if st.level >= 2:
                lines.extend(
                    self.generate_suricata_rules_for_device(
                        dev_id, st.src_ip, st.level, sid_offset=idx, admin_approved=st.admin_override
                    )
                )
        return ("\n".join(lines) + "\n") if lines else "# empty\n"


class VerifyAndRelaxController:
    """Closed-loop verify-and-relax containment controller decoupled from 6h Trust Score."""

    def __init__(
        self,
        device_ips: Dict[str, str],
        device_profiles: Dict[str, Any],
        criticality_cfg: Optional[Dict[str, Any]] = None,
        dynamic_rules_path: str = DYNAMIC_RULES_PATH,
        reload_script_path: str = RELOAD_SCRIPT_PATH,
        audit_path: str = CONTAINMENT_AUDIT_PATH,
        min_dwell_s: Optional[float] = None,
        clean_windows_to_relax: Optional[int] = None,
        hysteresis_cooldown_s: Optional[float] = None,
        min_reload_interval_s: Optional[float] = None,
        exec_fn: Optional[Callable[[List[str]], Tuple[int, str]]] = None,
        dry_run: bool = False,
        preview_cfg: Optional[Dict[str, Any]] = None,
        evidence_cfg: Optional[Dict[str, Any]] = None,
        policy_cfg: Optional[Dict[str, Any]] = None,
        preview_cfg_path: Optional[str] = None,
        policy_cfg_path: Optional[str] = None,
    ) -> None:
        resolved_preview_cfg = dict(preview_cfg) if preview_cfg is not None else load_preview_config(preview_cfg_path)
        resolved_policy_cfg = dict(policy_cfg) if policy_cfg is not None else load_policy_config(policy_cfg_path)
        self.policy_cfg = resolved_policy_cfg
        self.rule_gen = HybridRuleGenerator(
            device_profiles,
            criticality_cfg,
            preview_cfg=resolved_preview_cfg,
            policy_cfg=resolved_policy_cfg,
        )
        self.preview_engine = ImpactPreviewEngine(device_profiles, preview_cfg=resolved_preview_cfg)
        self.evidence_engine = EvidencePolicyEngine(policy_cfg=evidence_cfg)
        self.dynamic_rules_path = dynamic_rules_path
        self.reload_script_path = reload_script_path
        self.audit_path = audit_path
        self.min_dwell_s = float(min_dwell_s if min_dwell_s is not None else resolved_policy_cfg.get("min_dwell_s", 60.0))
        self.clean_windows_to_relax = int(clean_windows_to_relax if clean_windows_to_relax is not None else resolved_policy_cfg.get("clean_windows_to_relax", 3))
        self.hysteresis_cooldown_s = float(hysteresis_cooldown_s if hysteresis_cooldown_s is not None else resolved_policy_cfg.get("hysteresis_cooldown_s", 30.0))
        self.min_reload_interval_s = float(min_reload_interval_s if min_reload_interval_s is not None else resolved_policy_cfg.get("min_reload_interval_s", 10.0))
        self.high_risk_conf_threshold = float(resolved_policy_cfg.get("high_risk_conf_threshold", 0.70))
        self.dry_run = bool(dry_run)
        self._exec = exec_fn or self._default_exec
        self._last_reload_wall: float = -1e9
        self.global_cap_active: bool = False
        self.audit_entries: List[Dict[str, Any]] = []
        self._last_audit_hash: str = self._load_last_audit_hash()

        self.states: Dict[str, DeviceContainmentState] = {}
        for dev_id, src_ip in sorted(device_ips.items()):
            crit_cls, max_auto = self.rule_gen.get_cap(dev_id)
            self.states[dev_id] = DeviceContainmentState(
                device_id=dev_id,
                src_ip=src_ip,
                criticality_class=crit_cls,
                max_auto_level=max_auto,
            )

    @staticmethod
    def _default_exec(cmd: List[str]) -> Tuple[int, str]:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        return res.returncode, res.stdout

    def _apply_rules_and_reload(self) -> Tuple[str, float]:
        old_txt = ""
        if os.path.exists(self.dynamic_rules_path):
            with open(self.dynamic_rules_path, "r", encoding="utf-8") as rf:
                old_txt = rf.read()
        new_txt = self.rule_gen.render_dynamic_rules(self.states)
        diff = "".join(difflib.unified_diff(old_txt.splitlines(True), new_txt.splitlines(True), fromfile="old", tofile="new"))
        if old_txt == new_txt:
            return "", 0.0

        os.makedirs(os.path.dirname(os.path.abspath(self.dynamic_rules_path)), exist_ok=True)
        with open(self.dynamic_rules_path, "w", encoding="utf-8", newline="\n") as wf:
            wf.write(new_txt)

        if self.dry_run:
            return diff, 0.0

        now_w = time.monotonic()
        if (now_w - self._last_reload_wall) < self.min_reload_interval_s:
            return diff, 0.0
        t0 = time.monotonic()
        self._exec(["bash", self.reload_script_path])
        lat_ms = round((time.monotonic() - t0) * 1000.0, 2)
        self._last_reload_wall = time.monotonic()
        return diff, lat_ms

    def _sync_l1_iptables(self, st: DeviceContainmentState, enable: bool) -> None:
        if self.dry_run:
            return
        for cmd in self.rule_gen.build_l1_iptables_cmds(st.device_id, st.src_ip, enable=enable):
            self._exec(cmd)

    def _load_last_audit_hash(self) -> str:
        if not os.path.exists(self.audit_path):
            return GENESIS_HASH
        last_line = ""
        try:
            with open(self.audit_path, "r", encoding="utf-8") as af:
                for line in af:
                    if line.strip():
                        last_line = line
            if last_line:
                obj = json.loads(last_line)
                return str(obj.get("entry_hash", GENESIS_HASH))
        except Exception:
            pass
        return GENESIS_HASH

    def current_rule_table_hash(self) -> str:
        """SHA-256 hash of active per-device containment levels + rendered dynamic rules."""
        payload = {
            "levels": {dev: st.level for dev, st in sorted(self.states.items())},
            "global_cap": self.global_cap_active,
            "rules": self.rule_gen.render_dynamic_rules(self.states),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def _write_audit(
        self,
        st: DeviceContainmentState,
        old_level: int,
        new_level: int,
        evidence: Any,
        diff: str,
        reload_ms: float,
        now_ts: float,
        preview_decision: Optional[Dict[str, Any]] = None,
        evidence_decision: Optional[Dict[str, Any]] = None,
    ) -> None:
        entry: Dict[str, Any] = {
            "timestamp": now_ts,
            "device_key": f"{st.device_id}@{st.src_ip}",
            "device_id": st.device_id,
            "trigger_evidence": evidence,
            "old_level": LEVEL_NAMES[old_level],
            "new_level": LEVEL_NAMES[new_level],
            "cap_applied": st.cap_enforced,
            "criticality_class": st.criticality_class,
            "rule_diff": diff.strip(),
            "reload_latency_ms": reload_ms,
            "prev_hash": self._last_audit_hash,
        }
        if preview_decision is not None:
            entry["preview_vector"] = preview_decision.get("preview_vector", [])
            entry["chosen_level"] = LEVEL_NAMES[new_level]
            entry["suppression_threshold_pct"] = preview_decision.get("suppression_threshold_pct")
            entry["selection_reason"] = preview_decision.get("selection_reason", "")
        if evidence_decision is not None:
            entry["evidence_tier"] = evidence_decision.get("evidence_tier")
            entry["triggered_planes"] = list(evidence_decision.get("triggered_planes", []))
            entry["evidence_max_level"] = evidence_decision.get("evidence_max_level")
            entry["effective_max_level"] = evidence_decision.get("effective_max_level")
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry["entry_hash"] = hashlib.sha256(canonical).hexdigest()
        self._last_audit_hash = entry["entry_hash"]
        self.audit_entries.append(entry)
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.audit_path)), exist_ok=True)
            with open(self.audit_path, "a", encoding="utf-8") as af:
                af.write(json.dumps(entry) + "\n")
        except OSError:
            pass

    def _transition(
        self,
        st: DeviceContainmentState,
        target_level: int,
        evidence: Any,
        now_ts: float,
        admin_approved: bool = False,
        preview_decision: Optional[Dict[str, Any]] = None,
        evidence_decision: Optional[Dict[str, Any]] = None,
    ) -> int:
        old_level = st.level
        if target_level > st.max_auto_level and not admin_approved:
            st.cap_enforced = True
            target_level = st.max_auto_level
        else:
            st.cap_enforced = bool(preview_decision.get("cap_limited", False)) if (preview_decision and not admin_approved) else False

        if target_level == old_level:
            return st.level

        st.admin_override = bool(admin_approved and target_level > st.max_auto_level)
        if old_level != 1 and target_level == 1:
            self._sync_l1_iptables(st, enable=True)
        elif old_level == 1 and target_level != 1:
            self._sync_l1_iptables(st, enable=False)

        st.level = target_level
        st.level_entered_ts = now_ts
        st.clean_streak = 0
        if target_level < old_level:
            st.last_relaxed_ts = now_ts

        diff, reload_ms = self._apply_rules_and_reload()
        self._write_audit(
            st, old_level, target_level, evidence, diff, reload_ms, now_ts,
            preview_decision=preview_decision,
            evidence_decision=evidence_decision,
        )
        return st.level

    def process_fused_event(
        self,
        fev: Dict[str, Any],
        now_ts: Optional[float] = None,
        recent_events: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[DeviceContainmentState]:
        now = float(now_ts if now_ts is not None else time.time())
        dev_id = fev.get("device_id")
        if dev_id not in self.states:
            return None
        st = self.states[dev_id]
        planes = list(fev.get("planes_triggered", []))
        conf = float(fev.get("confidence", 0.0))
        high_risk = len(planes) > 0 and conf >= self.high_risk_conf_threshold
        events = recent_events if recent_events is not None else fev.get("recent_events")

        if high_risk:
            st.clean_streak = 0
            ev_dec = self.evidence_engine.evaluate(fev, st.max_auto_level)
            effective_cap = int(ev_dec["effective_max_level"])
            if effective_cap <= 0:
                return st
            if st.level == 0:
                if (now - st.last_relaxed_ts) >= self.hysteresis_cooldown_s:
                    pdec = self.preview_engine.select_level(
                        dev_id, effective_cap, recent_events=events, current_level=0
                    )
                    target = min(effective_cap, int(pdec["chosen_level"]))
                    self._transition(
                        st, target, fev.get("evidence", planes), now,
                        preview_decision=pdec, evidence_decision=ev_dec,
                    )
            elif (now - st.level_entered_ts) >= self.min_dwell_s:
                if st.level < effective_cap:
                    pdec = self.preview_engine.select_level(
                        dev_id, effective_cap, recent_events=events, current_level=st.level
                    )
                    target = min(effective_cap, max(int(pdec["chosen_level"]), st.level + 1))
                    if target != int(pdec["chosen_level"]):
                        pdec = dict(pdec)
                        pdec["selection_reason"] = (
                            f"post_dwell_escalate_L{st.level}_to_L{target}; {pdec['selection_reason']}"
                        )
                    self._transition(
                        st, target, fev.get("evidence", planes), now,
                        preview_decision=pdec, evidence_decision=ev_dec,
                    )
                elif st.level >= st.max_auto_level:
                    st.cap_enforced = True
        else:
            if st.level > 0:
                st.clean_streak += 1
                if (now - st.level_entered_ts) >= self.min_dwell_s and st.clean_streak >= self.clean_windows_to_relax:
                    self._transition(st, st.level - 1, {"reason": "verify_and_relax_clean_streak"}, now)
        return st

    def process_campaign_event(self, camp: Dict[str, Any], now_ts: Optional[float] = None) -> None:
        now = float(now_ts if now_ts is not None else time.time())
        if camp.get("classification") != "CAMPAIGN_COORDINATED":
            return
        if not self.global_cap_active:
            self.global_cap_active = True
            if not self.dry_run:
                for cmd in self.rule_gen.build_global_broker_cap_cmds(enable=True):
                    self._exec(cmd)
        for dev_id in camp.get("affected_devices", []):
            if dev_id in self.states:
                st = self.states[dev_id]
                ev_dec = self.evidence_engine.evaluate(camp, st.max_auto_level)
                effective_cap = int(ev_dec["effective_max_level"])
                pdec = self.preview_engine.select_level(
                    dev_id, effective_cap, recent_events=camp.get("recent_events_by_device", {}).get(dev_id), current_level=st.level
                )
                target = min(effective_cap, max(int(pdec["chosen_level"]), st.level + 1, 2))
                self._transition(
                    st, target, {"campaign_id": camp.get("campaign_id")}, now,
                    preview_decision=pdec, evidence_decision=ev_dec,
                )

    def admin_set_level(self, device_id: str, target_level: int, reason: str = "admin_override", now_ts: Optional[float] = None) -> int:
        if device_id not in self.states:
            raise KeyError(f"Unknown device {device_id}")
        now = float(now_ts if now_ts is not None else time.time())
        return self._transition(self.states[device_id], int(target_level), {"admin_reason": reason}, now, admin_approved=True)

    def cleanup_all(self, now_ts: Optional[float] = None) -> None:
        now = float(now_ts if now_ts is not None else time.time())
        for st in self.states.values():
            if st.level == 1:
                self._sync_l1_iptables(st, enable=False)
            if st.level != 0:
                st.level = 0
                st.admin_override = False
                st.cap_enforced = False
                st.level_entered_ts = now
        if self.global_cap_active:
            self.global_cap_active = False
            if not self.dry_run:
                for cmd in self.rule_gen.build_global_broker_cap_cmds(enable=False):
                    self._exec(cmd)
        self._apply_rules_and_reload()
