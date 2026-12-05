"""Passive AF_PACKET MQTT header tap for edge_sensor (standard library only).

Captures real-time TCP/1883 MQTT control packet arrival timestamps on eth1
(device_net) and writes EVE-compatible JSONL records without storing payload text.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import signal
import socket
import struct
import sys
from typing import Any, Dict, List, Optional, Tuple


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def _flow_id(src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> int:
    key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(key).digest()[:8], "big") & ((1 << 62) - 1)


def _decode_varint(buf: bytes, pos: int) -> Tuple[Optional[int], int]:
    mult = 1
    val = 0
    for _ in range(4):
        if pos >= len(buf):
            return None, pos
        b = buf[pos]
        pos += 1
        val += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            return val, pos
        mult *= 128
    return None, pos


def _read_utf8(buf: bytes, pos: int) -> Tuple[Optional[str], int]:
    if pos + 2 > len(buf):
        return None, pos
    ln = struct.unpack("!H", buf[pos : pos + 2])[0]
    pos += 2
    if pos + ln > len(buf):
        return None, pos
    return buf[pos : pos + ln].decode("utf-8", errors="replace"), pos + ln


def parse_mqtt_frames(payload: bytes) -> List[Dict[str, Any]]:
    """Parse one or more MQTT v3.1.1 frames from a TCP payload (metadata only)."""
    frames: List[Dict[str, Any]] = []
    pos = 0
    while pos + 2 <= len(payload):
        hdr = payload[pos]
        ptype = (hdr >> 4) & 0x0F
        flags = hdr & 0x0F
        rem_len, vpos = _decode_varint(payload, pos + 1)
        if rem_len is None or vpos + rem_len > len(payload):
            break
        body = payload[vpos : vpos + rem_len]
        pos = vpos + rem_len

        if ptype == 1:  # CONNECT
            proto, p = _read_utf8(body, 0)
            if proto is None or p + 4 > len(body):
                continue
            p_ver = body[p]
            c_flags = body[p + 1]
            p += 4  # proto_ver(1) + flags(1) + keepalive(2)
            cid, _ = _read_utf8(body, p)
            frames.append({
                "connect": {
                    "protocol_string": proto,
                    "protocol_version": p_ver,
                    "client_id": cid or "",
                    "flags": {
                        "clean_session": bool(c_flags & 0x02),
                        "will": bool(c_flags & 0x04),
                        "username": bool(c_flags & 0x80),
                        "password": bool(c_flags & 0x40),
                    },
                }
            })
        elif ptype == 3:  # PUBLISH
            dup = bool(flags & 0x08)
            qos = (flags >> 1) & 0x03
            retain = bool(flags & 0x01)
            topic, p = _read_utf8(body, 0)
            if topic is None:
                continue
            if qos > 0:
                p += 2  # packet identifier
            msg_len = max(0, len(body) - p)
            frames.append({
                "publish": {
                    "qos": qos,
                    "retain": retain,
                    "dup": dup,
                    "topic": topic,
                    "payload_len": msg_len,
                }
            })
        elif ptype == 8:  # SUBSCRIBE
            if len(body) < 2:
                continue
            mid = struct.unpack("!H", body[:2])[0]
            p = 2
            topics = []
            while p < len(body):
                tp, p = _read_utf8(body, p)
                if tp is None or p >= len(body):
                    break
                tqos = body[p] & 0x03
                p += 1
                topics.append({"topic": tp, "qos": tqos})
            frames.append({"subscribe": {"qos": 1, "message_id": mid, "topics": topics}})
        elif ptype == 14:  # DISCONNECT
            frames.append({"disconnect": {"qos": 0, "retain": False, "dup": False}})
    return frames


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--iface", default="eth1")
    p.add_argument("--port", type=int, default=1883)
    p.add_argument("--out", default="/edge_sensor/logs/mqtt_tap.jsonl")
    p.add_argument("--duration", type=float, default=0.0)
    args = p.parse_args()

    running = True

    def stop(*_a):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sock.bind((args.iface, 0))
    sock.settimeout(0.5)

    # Deduplicate (src_ip, src_port, tcp_seq, tcp_len) against TCP retransmissions/duplicates
    seen_tcp = set()
    with open(args.out, "w", encoding="utf-8") as fh:
        import time
        t_end = (time.monotonic() + args.duration) if args.duration > 0 else None
        while running:
            if t_end is not None and time.monotonic() >= t_end:
                break
            try:
                raw, _addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if len(raw) < 34:
                continue
            eth_proto = struct.unpack("!H", raw[12:14])[0]
            if eth_proto != 0x0800:
                continue
            ip_off = 14
            ihl = (raw[ip_off] & 0x0F) * 4
            if raw[ip_off + 9] != 6 or len(raw) < ip_off + ihl + 20:
                continue
            src_ip = socket.inet_ntoa(raw[ip_off + 12 : ip_off + 16])
            dst_ip = socket.inet_ntoa(raw[ip_off + 16 : ip_off + 20])
            tcp_off = ip_off + ihl
            src_port, dst_port, tcp_seq, _ack, off_flags = struct.unpack("!HHIIH", raw[tcp_off : tcp_off + 14])
            if dst_port != args.port:
                continue
            data_off = ((off_flags >> 12) & 0x0F) * 4
            app_off = tcp_off + data_off
            if app_off >= len(raw):
                continue
            app_data = raw[app_off:]
            dedup_k = (src_ip, src_port, tcp_seq, len(app_data))
            if dedup_k in seen_tcp:
                continue
            seen_tcp.add(dedup_k)
            ts = _iso_now()
            fid = _flow_id(src_ip, src_port, dst_ip, dst_port)
            for frame in parse_mqtt_frames(app_data):
                rec = {
                    "timestamp": ts,
                    "flow_id": fid,
                    "event_type": "mqtt",
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dest_ip": dst_ip,
                    "dest_port": dst_port,
                    "proto": "TCP",
                    "mqtt": frame,
                }
                fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
            fh.flush()
    sock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
