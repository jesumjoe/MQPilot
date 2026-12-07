"""Passive AF_PACKET MQTT header tap for edge_sensor (standard library only).

Captures real-time TCP/1883 MQTT control packet arrival timestamps on eth1
(device_net) with per-flow TCP sequence-ordered stream reassembly so payloads
spanning multiple TCP segments and pipelined MQTT frames in one TCP segment are
both parsed with byte-exact payload lengths (never storing payload text).
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple


def detect_iface_for_subnet(subnet_prefix: str = "172.28.10.") -> str:
    """Select capture interface by device_net IPv4 prefix rather than hardcoding eth1."""
    try:
        res = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[3].startswith(subnet_prefix):
                return parts[1]
    except Exception:
        pass
    return "eth1"


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def _flow_id(src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> int:
    key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(key).digest()[:8], "big") & ((1 << 62) - 1)


def _seq_lt(a: int, b: int) -> bool:
    return ((a - b) & 0xFFFFFFFF) > 0x80000000


def _seq_diff(a: int, b: int) -> int:
    """Signed 32-bit difference a - b."""
    d = (a - b) & 0xFFFFFFFF
    return d - 0x100000000 if d >= 0x80000000 else d


def _decode_varint(buf: bytes, pos: int) -> Tuple[Optional[int], int, bool]:
    """Return (value, next_pos, malformed). value is None if incomplete."""
    mult = 1
    val = 0
    for _ in range(4):
        if pos >= len(buf):
            return None, pos, False
        b = buf[pos]
        pos += 1
        val += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            return val, pos, False
        mult *= 128
    return None, pos, True


def _read_utf8(buf: bytes, pos: int) -> Tuple[Optional[str], int]:
    if pos + 2 > len(buf):
        return None, pos
    ln = struct.unpack("!H", buf[pos : pos + 2])[0]
    pos += 2
    if pos + ln > len(buf):
        return None, pos
    return buf[pos : pos + ln].decode("utf-8", errors="replace"), pos + ln


def parse_mqtt_stream_prefix(payload: bytes) -> Tuple[List[Dict[str, Any]], int]:
    """Parse complete MQTT v3.1.1 frames from start of buffer; return (frames, bytes_consumed)."""
    frames: List[Dict[str, Any]] = []
    pos = 0
    n = len(payload)
    while pos + 2 <= n:
        hdr = payload[pos]
        ptype = (hdr >> 4) & 0x0F
        flags = hdr & 0x0F
        rem_len, vpos, malformed = _decode_varint(payload, pos + 1)
        if malformed or ptype == 0 or ptype > 14:
            # Desynchronized or non-MQTT stream; discard buffer
            return frames, n
        if rem_len is None or vpos + rem_len > n:
            # Incomplete frame; wait for subsequent TCP segment(s)
            break
        body = payload[vpos : vpos + rem_len]
        pos = vpos + rem_len

        if ptype == 1:  # CONNECT
            proto, p = _read_utf8(body, 0)
            if proto is None or p + 4 > len(body):
                continue
            p_ver = body[p]
            c_flags = body[p + 1]
            p += 4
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
                if p + 2 > len(body):
                    continue
                p += 2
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
    return frames, pos


def parse_mqtt_frames(payload: bytes) -> List[Dict[str, Any]]:
    frames, _ = parse_mqtt_stream_prefix(payload)
    return frames


class _TCPFlowAssembler:
    """Reassembles in-order TCP payload bytes per flow for exact multi-segment MQTT parsing."""

    def __init__(self) -> None:
        self.next_seq: Optional[int] = None
        self.buf = bytearray()
        self.head_ts: Optional[str] = None
        self.ooo: Dict[int, Tuple[bytes, str]] = {}

    def push(self, seq: int, data: bytes, ts: str, syn: bool) -> List[Tuple[str, Dict[str, Any]]]:
        if syn and not data:
            self.next_seq = (seq + 1) & 0xFFFFFFFF
            self.buf.clear()
            self.ooo.clear()
            self.head_ts = None
            return []
        if not data:
            return []
        if self.next_seq is None:
            self.next_seq = seq

        diff = _seq_diff(seq, self.next_seq)
        if diff < 0:
            trim = -diff
            if trim >= len(data):
                return []  # pure retransmission
            data = data[trim:]
            seq = self.next_seq
            diff = 0

        if diff > 0:
            if len(self.ooo) < 64:
                self.ooo[seq] = (data, ts)
            return []

        # Exact next_seq match
        if not self.buf:
            self.head_ts = ts
        self.buf.extend(data)
        self.next_seq = (self.next_seq + len(data)) & 0xFFFFFFFF

        while self.next_seq in self.ooo:
            odata, _ots = self.ooo.pop(self.next_seq)
            self.buf.extend(odata)
            self.next_seq = (self.next_seq + len(odata)) & 0xFFFFFFFF

        frames, consumed = parse_mqtt_stream_prefix(bytes(self.buf))
        emit_ts = self.head_ts or ts
        if consumed > 0:
            del self.buf[:consumed]
            self.head_ts = ts if self.buf else None
        return [(emit_ts, f) for f in frames]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--iface", default="")
    p.add_argument("--subnet-prefix", default="172.28.10.")
    p.add_argument("--port", type=int, default=1883)
    p.add_argument("--out", default="/edge_sensor/logs/mqtt_tap.jsonl")
    p.add_argument("--log", default="/edge_sensor/logs/tap.log")
    p.add_argument("--pidfile", default="")
    p.add_argument("--duration", type=float, default=0.0)
    args = p.parse_args()

    iface = args.iface or detect_iface_for_subnet(args.subnet_prefix)
    running = True

    def stop(*_a: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    sock.bind((iface, 0))
    sock.settimeout(0.5)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    if args.log:
        os.makedirs(os.path.dirname(os.path.abspath(args.log)), exist_ok=True)
    if args.pidfile:
        with open(args.pidfile, "w", encoding="utf-8") as pf:
            pf.write(str(os.getpid()))

    flows: Dict[Tuple[str, int, str, int], _TCPFlowAssembler] = {}
    packets_seen = 0
    frames_parsed = 0
    frames_dropped = 0
    last_stat_t = time.monotonic()

    def write_log(msg: str) -> None:
        if args.log:
            with open(args.log, "a", encoding="utf-8") as lf:
                lf.write(f"[{_iso_now()}] {msg}\n")

    write_log(f"START iface={iface} subnet_prefix={args.subnet_prefix} port={args.port}")

    try:
        with open(args.out, "w", encoding="utf-8") as fh:
            t_end = (time.monotonic() + args.duration) if args.duration > 0 else None
            while running:
                now_m = time.monotonic()
                if now_m - last_stat_t >= 30.0:
                    write_log(f"STATS iface={iface} packets_seen={packets_seen} mqtt_frames_parsed={frames_parsed} frames_dropped={frames_dropped}")
                    last_stat_t = now_m
                if t_end is not None and now_m >= t_end:
                    break
                try:
                    raw, _addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                packets_seen += 1
                if len(raw) < 34:
                    continue
                eth_proto = struct.unpack("!H", raw[12:14])[0]
                if eth_proto != 0x0800:
                    continue
                ip_off = 14
                ver_ihl = raw[ip_off]
                ihl = (ver_ihl & 0x0F) * 4
                ip_total_len = struct.unpack("!H", raw[ip_off + 2 : ip_off + 4])[0]
                ip_end = min(len(raw), ip_off + ip_total_len)
                if raw[ip_off + 9] != 6 or ip_end < ip_off + ihl + 20:
                    continue
                src_ip = socket.inet_ntoa(raw[ip_off + 12 : ip_off + 16])
                dst_ip = socket.inet_ntoa(raw[ip_off + 16 : ip_off + 20])
                tcp_off = ip_off + ihl
                src_port, dst_port, tcp_seq, _ack, off_flags = struct.unpack(
                    "!HHIIH", raw[tcp_off : tcp_off + 14]
                )
                if dst_port != args.port:
                    continue
                data_off = ((off_flags >> 12) & 0x0F) * 4
                syn_flag = bool(off_flags & 0x0002)
                fin_rst = bool(off_flags & 0x0005)
                app_off = tcp_off + data_off
                app_data = raw[app_off:ip_end] if app_off < ip_end else b""

                fkey = (src_ip, src_port, dst_ip, dst_port)
                assembler = flows.get(fkey)
                if assembler is None or (syn_flag and not app_data):
                    assembler = _TCPFlowAssembler()
                    flows[fkey] = assembler

                ts = _iso_now()
                fid = _flow_id(src_ip, src_port, dst_ip, dst_port)
                for frame_ts, frame in assembler.push(tcp_seq, app_data, ts, syn_flag):
                    frames_parsed += 1
                    rec = {
                        "timestamp": frame_ts,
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
                if fin_rst and not assembler.buf:
                    flows.pop(fkey, None)
                fh.flush()
    finally:
        write_log(f"STOP iface={iface} packets_seen={packets_seen} mqtt_frames_parsed={frames_parsed} frames_dropped={frames_dropped}")
        sock.close()
        if args.pidfile and os.path.exists(args.pidfile):
            try:
                os.remove(args.pidfile)
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
