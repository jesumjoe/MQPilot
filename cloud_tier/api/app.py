"""Stage 6 Cloud Tier API: Live Trust Score, State Machine, Fused/Campaign Ingestion & TIP Guard."""
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from flask import Flask, jsonify, request

from explanations import build_device_explanation, build_device_xai, build_posture_advisor
from trust_engine import LAB_DEVICES, TIPGuard, TrustStateManager, contains_raw_payload

app = Flask(__name__)
trust_mgr = TrustStateManager(LAB_DEVICES)
tip_guard = TIPGuard()


def _extract_admin_token() -> str:
    hdr = request.headers.get("X-Admin-Token", "").strip()
    if hdr:
        return hdr
    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _require_admin() -> bool:
    expected = os.environ.get("MQPILOT_ADMIN_TOKEN", "")
    token = _extract_admin_token()
    return bool(expected and token and hmac.compare_digest(token, expected))


def _load_json_candidates(paths):
    for p in paths:
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    return True, json.load(fh)
            except Exception:
                return False, None
    return False, None


def _proxy_sim_request(method: str, path: str, body_dict=None):
    base_url = os.environ.get("SIM_CONTROLLER_URL", "http://172.28.20.30:8090").rstrip("/")
    secret = os.environ.get("MQPILOT_SIM_SECRET", "dev-sim-secret")
    raw_body = json.dumps(body_dict).encode("utf-8") if body_dict is not None else b""
    ts_str = f"{time.time():.3f}"
    nonce = uuid.uuid4().hex
    body_hash = hashlib.sha256(raw_body).hexdigest()
    msg = f"{ts_str}:{nonce}:{method.upper()}:{path}:{body_hash}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    headers = {
        "X-Sim-Auth": sig,
        "X-Sim-Timestamp": ts_str,
        "X-Sim-Nonce": nonce,
    }
    if body_dict is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=raw_body if body_dict is not None else None,
        headers=headers,
        method=method.upper(),
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15.0) as resp:
            return jsonify(json.loads(resp.read().decode("utf-8"))), int(resp.status)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return jsonify(json.loads(raw)), int(exc.code)
        except Exception:
            return jsonify({"error": raw[:300]}), int(exc.code)
    except Exception as exc:
        return jsonify({"error": f"sim_controller unreachable: {exc}"}), 502


def _demo_replay_devices():
    t = int(time.time()) % 70
    state = "Normal" if t < 20 else ("Observed" if t < 35 else ("Suspicious" if t < 50 else "Critical"))
    return [
        {**d, "state": state if d["id"] == "temp-sensor-01" else "Normal", "trust_score": 100, "metrics": {"packet_rate": 1, "anomaly_score": 0.0, "last_seen": int(time.time())}, "active_flags": [], "recent_events": []}
        for d in LAB_DEVICES
    ]


@app.route("/api/devices")
def api_devices():
    if request.args.get("mode") == "demo_replay":
        return jsonify(_demo_replay_devices())
    return jsonify(trust_mgr.snapshot_devices())


@app.route("/api/alerts")
def api_alerts():
    return jsonify(list(reversed(trust_mgr.alerts[-20:])))


@app.route("/api/campaigns")
def api_campaigns():
    return jsonify(trust_mgr.campaigns)


@app.route("/api/ingest/fused", methods=["POST"])
def api_ingest_fused():
    data = request.get_json(force=True, silent=True) or {}
    try:
        rec = trust_mgr.ingest_fused_event(data)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if rec is None:
        return jsonify({"error": "Unknown device"}), 404
    return jsonify({"status": "ok", "device_id": rec["id"], "state": rec["state"], "trust_score": rec["trust_score"]})


@app.route("/api/ingest/campaign", methods=["POST"])
def api_ingest_campaign():
    data = request.get_json(force=True, silent=True) or {}
    try:
        trust_mgr.ingest_campaign_event(data)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "ok"})


@app.route("/api/devices/<device_id>/release", methods=["POST"])
def api_release_device(device_id: str):
    data = request.get_json(force=True, silent=True) or {}
    token = _extract_admin_token() or data.get("token")
    new_state = str(data.get("new_state", "Normal"))
    ok, msg = trust_mgr.admin_release(device_id, token, new_state=new_state)
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 403)


@app.route("/api/tip/ingest", methods=["POST"])
def api_tip_ingest():
    pkg = request.get_json(force=True, silent=True) or {}
    ok, msg = tip_guard.verify_and_accept(pkg)
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)


@app.route("/api/containment/audit")
def api_containment_audit():
    return jsonify(trust_mgr.containment_audit)


@app.route("/api/ingest/containment", methods=["POST"])
def api_ingest_containment():
    data = request.get_json(force=True, silent=True) or {}
    try:
        trust_mgr.ingest_containment_audit(data)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "ok"})


@app.route("/api/devices/<device_id>/containment", methods=["POST"])
def api_device_containment(device_id: str):
    data = request.get_json(force=True, silent=True) or {}
    token = _extract_admin_token() or data.get("token")
    target_level = int(data.get("target_level", 0))
    ok, msg = trust_mgr.admin_containment_override(device_id, token, target_level)
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 403)


@app.route("/api/commands/issue", methods=["POST"])
def api_commands_issue():
    data = request.get_json(force=True, silent=True) or {}
    ok, resp = trust_mgr.issue_signed_command(
        device_id=str(data.get("device_id", "")),
        level=int(data.get("level", 0)),
        rule_spec=data.get("rule_spec") or {},
        lease_seconds=float(data.get("lease_seconds", 180.0)),
        evidence_ref=str(data.get("evidence_ref", "")),
        preview_ref=str(data.get("preview_ref", "")),
        admin_approval_token=request.headers.get("X-Admin-Token") or data.get("admin_approval_token"),
    )
    return jsonify(resp), (200 if ok else 400)


@app.route("/api/commands/pending")
def api_commands_pending():
    cmds = list(trust_mgr.pending_commands)
    trust_mgr.pending_commands.clear()
    return jsonify(cmds)


@app.route("/api/ingest/enforcement", methods=["POST"])
def api_ingest_enforcement():
    data = request.get_json(force=True, silent=True) or {}
    try:
        trust_mgr.ingest_enforcement_result(data)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "ok"})


@app.route("/api/ingest/heartbeat", methods=["POST"])
def api_ingest_heartbeat():
    data = request.get_json(force=True, silent=True) or {}
    try:
        ok, msg = trust_mgr.ingest_heartbeat(data)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)


@app.route("/api/devices/<device_id>/explanation")
def api_device_explanation(device_id: str):
    snap = trust_mgr.get_device_snapshot(device_id)
    if snap is None:
        return jsonify({"error": f"Unknown device {device_id}"}), 404
    return jsonify(build_device_explanation(snap))


@app.route("/api/devices/<device_id>/xai")
def api_device_xai(device_id: str):
    snap = trust_mgr.get_device_snapshot(device_id)
    if snap is None:
        return jsonify({"error": f"Unknown device {device_id}"}), 404
    return jsonify(build_device_xai(snap))


@app.route("/api/eval/summary")
def api_eval_summary():
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    eval_base_v1 = os.environ.get("MQPILOT_V1_EVAL_DIR", "/data/stage9_eval")
    eval_base_v2 = os.environ.get("MQPILOT_V2_EVAL_DIR", "/data/v2_eval")
    ml_base = os.environ.get("MQPILOT_CLOUD_ML_DIR", "/data/v2_cloud_ml")

    v1_tr_ok, v1_tr = _load_json_candidates([
        os.path.join(eval_base_v1, "exp1_3_4_trace_replay.json"),
        os.path.join(repo_root, "data", "stage9_eval", "exp1_3_4_trace_replay.json"),
    ])
    v1_e2_ok, v1_e2 = _load_json_candidates([
        os.path.join(eval_base_v1, "exp2_counterfactuals.json"),
        os.path.join(repo_root, "data", "stage9_eval", "exp2_counterfactuals.json"),
    ])
    v2_tr_ok, v2_tr = _load_json_candidates([
        os.path.join(eval_base_v2, "v2_trace_replay.json"),
        os.path.join(repo_root, "data", "v2_eval", "v2_trace_replay.json"),
    ])
    v2_e2_ok, v2_e2 = _load_json_candidates([
        os.path.join(eval_base_v2, "v2_exp2_counterfactuals.json"),
        os.path.join(repo_root, "data", "v2_eval", "v2_exp2_counterfactuals.json"),
    ])
    ml_ok, _ = _load_json_candidates([
        os.path.join(ml_base, "comparison.json"),
        os.path.join(repo_root, "data", "v2_cloud_ml", "comparison.json"),
    ])

    v1_h1 = (v1_e2 or {}).get("h1") or {}
    v2_h1 = (v2_e2 or {}).get("h1") or {}

    payload = {
        "v1": {
            "available": bool(v1_tr_ok or v1_e2_ok),
            "trace_replay_available": v1_tr_ok,
            "exp2_available": v1_e2_ok,
            "freeze_tag": "prereg-freeze",
            "verdicts": {
                "H1": v1_h1.get("verdict") if v1_e2_ok else None,
                "H2": ((v1_tr or {}).get("h2") or {}).get("verdict") if v1_tr_ok else None,
                "H3_weighted": ((v1_tr or {}).get("h3_weighted") or {}).get("verdict") if v1_tr_ok else None,
                "H3_equal": ((v1_tr or {}).get("h3_equal") or {}).get("verdict") if v1_tr_ok else None,
            },
            "h1_overall": v1_h1.get("overall") if v1_e2_ok else None,
            "h1_naive_zero": v1_h1.get("naive_zero") if v1_e2_ok else None,
            "h1_naive_level_mean": v1_h1.get("naive_level_mean") if v1_e2_ok else None,
            "h1_reduction_pct": v1_h1.get("mae_reduction_vs_best_naive_pct") if v1_e2_ok else None,
            "summaries": (v1_tr or {}).get("summaries") if v1_tr_ok else None,
        },
        "v2": {
            "available": bool(v2_tr_ok or v2_e2_ok),
            "trace_replay_available": v2_tr_ok,
            "exp2_available": v2_e2_ok,
            "freeze_tag": "v2-prereg-freeze",
            "verdicts": {
                "H1": v2_h1.get("verdict") if v2_e2_ok else None,
                "H2": ((v2_tr or {}).get("h2") or {}).get("verdict") if v2_tr_ok else None,
                "H3_weighted": ((v2_tr or {}).get("h3_weighted") or {}).get("verdict") if v2_tr_ok else None,
                "H3_equal": ((v2_tr or {}).get("h3_equal") or {}).get("verdict") if v2_tr_ok else None,
            },
            "summaries": (v2_tr or {}).get("summaries") if v2_tr_ok else None,
            "h2": (v2_tr or {}).get("h2") if v2_tr_ok else None,
            "h2_p3_vs_p4": (v2_tr or {}).get("h2_p3_vs_p4") if v2_tr_ok else None,
            "h3_weighted": (v2_tr or {}).get("h3_weighted") if v2_tr_ok else None,
            "h3_equal": (v2_tr or {}).get("h3_equal") if v2_tr_ok else None,
            "exp2_records": (v2_e2 or {}).get("records") if v2_e2_ok else None,
            "exp2_h1": v2_h1 if v2_e2_ok else None,
        },
        "ml_comparison_available": ml_ok,
    }
    if contains_raw_payload(payload):
        return jsonify({"error": "FR9 violation in eval summary"}), 500
    return jsonify(payload)


@app.route("/api/ml/comparison")
def api_ml_comparison():
    for p in ("/data/v2_cloud_ml/comparison.json", os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "v2_cloud_ml", "comparison.json")):
        if os.path.exists(p):
            with open(p, "r", encoding="utf-8") as fh:
                return jsonify(json.load(fh))
    return jsonify({"error": "comparison.json not found"}), 404


@app.route("/api/posture")
def api_posture():
    return jsonify(build_posture_advisor())


@app.route("/api/ingest/topology", methods=["POST"])
def api_ingest_topology():
    raw_body = request.get_data(cache=True) or b""
    sig = request.headers.get("X-TIP-Signature", "").strip()
    ts_str = request.headers.get("X-TIP-Timestamp", "").strip()
    secret = os.environ.get("MQPILOT_TIP_SECRET", "")
    if not secret or not sig or not ts_str:
        return jsonify({"error": "missing TIP signature headers"}), 401
    try:
        ts_val = float(ts_str)
    except ValueError:
        return jsonify({"error": "invalid TIP timestamp"}), 401
    if abs(time.time() - ts_val) > 60.0:
        return jsonify({"error": "expired TIP timestamp"}), 403
    expected = hmac.new(secret.encode("utf-8"), f"{ts_str}:".encode("utf-8") + raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return jsonify({"error": "invalid TIP signature"}), 401
    data = request.get_json(force=True, silent=True) or {}
    try:
        trust_mgr.ingest_topology(data)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "ok"})


@app.route("/api/topology")
def api_topology():
    snap = trust_mgr.get_topology()
    if contains_raw_payload(snap):
        return jsonify({"error": "FR9 violation in topology snapshot"}), 500
    return jsonify(snap)


@app.route("/api/sim/status", methods=["GET"])
def api_sim_status():
    if not _require_admin():
        return jsonify({"error": "Unauthorized: invalid or missing admin token"}), 401
    return _proxy_sim_request("GET", "/sim/status")


@app.route("/api/sim/devices/<device_id>/lifecycle", methods=["POST"])
def api_sim_lifecycle(device_id: str):
    if not _require_admin():
        return jsonify({"error": "Unauthorized: invalid or missing admin token"}), 401
    body = request.get_json(force=True, silent=True) or {}
    return _proxy_sim_request("POST", f"/sim/devices/{device_id}/lifecycle", body)


@app.route("/api/sim/devices/<device_id>/scenario", methods=["POST"])
def api_sim_scenario(device_id: str):
    if not _require_admin():
        return jsonify({"error": "Unauthorized: invalid or missing admin token"}), 401
    body = request.get_json(force=True, silent=True) or {}
    return _proxy_sim_request("POST", f"/sim/devices/{device_id}/scenario", body)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
