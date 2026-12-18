"""Stage 6 Cloud Tier API: Live Trust Score, State Machine, Fused/Campaign Ingestion & TIP Guard."""
import json
import os
import time
from flask import Flask, jsonify, request

from explanations import build_device_explanation, build_device_xai, build_posture_advisor
from trust_engine import LAB_DEVICES, TIPGuard, TrustStateManager

app = Flask(__name__)
trust_mgr = TrustStateManager(LAB_DEVICES)
tip_guard = TIPGuard()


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
    token = request.headers.get("X-Admin-Token") or data.get("token")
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
    token = request.headers.get("X-Admin-Token") or data.get("token")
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


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
