"""
DiodeGuard Live Network Capture Agent

Captures real, live packets from your physical/virtual network adapter
(Wi-Fi, Ethernet, or SPAN/TAP) using Scapy + Npcap/libpcap, aggregates
unidirectional flow features, and streams them to the DiodeGuard Backend
via POST /flows/ingest.

Usage:
    pip install scapy httpx python-dotenv
    python live_agent.py
"""

from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import math
import os
import time
from typing import Optional

from dotenv import load_dotenv
import httpx

load_dotenv()

BACKEND_URL = os.getenv("DIODEGUARD_BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")
INGEST_API_KEY = os.getenv("INGEST_API_KEY", "diodeguard-live-ingest-secret-2026")
INTERFACE: Optional[str] = os.getenv("SNIFFER_INTERFACE") or None

http_client = httpx.Client(timeout=10.0)
flow_cache = defaultdict(
    lambda: {
        "packet_count": 0,
        "byte_count": 0,
        "syn_count": 0,
        "syn_no_ack_count": 0,
        "rst_count": 0,
        "udp_count": 0,
        "icmp_count": 0,
        "start_time": time.time(),
        "last_time": time.time(),
        "packet_sizes": [],
        "iats": [],
        "dns_domain": None,
    }
)


def compute_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    probs = [text.count(c) / n for c in set(text)]
    return float(-sum(p * math.log2(p) for p in probs if p > 0))


def _emit_flow(flow_key: tuple, stats: dict) -> None:
    src_ip, dst_ip, dst_port, proto = flow_key
    now = time.time()
    duration = max(now - stats["start_time"], 0.001)
    pkt_count = max(stats["packet_count"], 1)
    sizes = stats["packet_sizes"] or [64]
    mean_size = sum(sizes) / len(sizes)
    std_size = math.sqrt(sum((s - mean_size) ** 2 for s in sizes) / len(sizes))
    mean_iat = sum(stats["iats"]) / len(stats["iats"]) if stats["iats"] else duration

    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "destination_port": dst_port,
        "protocol": proto,
        "packet_count": pkt_count,
        "avg_packet_size": round(mean_size, 2),
        "packet_size_std": round(std_size, 2),
        "flow_duration": round(duration, 4),
        "packets_per_sec": round(pkt_count / duration, 2),
        "bytes_per_sec": round(stats["byte_count"] / duration, 2),
        "syn_ratio": round(stats["syn_count"] / pkt_count, 4),
        "syn_no_ack_ratio": round(stats["syn_no_ack_count"] / pkt_count, 4),
        "rst_ratio": round(stats["rst_count"] / pkt_count, 4),
        "udp_ratio": round(stats["udp_count"] / pkt_count, 4),
        "icmp_ratio": round(stats["icmp_count"] / pkt_count, 4),
        "inter_arrival_time": round(mean_iat, 4),
        "entropy": round(compute_entropy(stats["dns_domain"] or src_ip), 4),
        "ja3_fingerprint": hashlib.md5(f"{src_ip}:{dst_port}:{proto}".encode()).hexdigest(),
        "dns_domain": stats["dns_domain"],
    }

    try:
        resp = http_client.post(
            f"{BACKEND_URL}/flows/ingest",
            json=payload,
            headers={"X-API-Key": INGEST_API_KEY},
        )
        if resp.status_code == 201:
            data = resp.json()
            label = data.get("predicted_label", "Normal")
            tag = "ALERT" if label != "Normal" else "FLOW "
            print(f"[{tag}] {src_ip} -> {dst_ip}:{dst_port} ({proto}) | {pkt_count} pkts | {label}")
        else:
            print(f"[WARN] Ingest failed ({resp.status_code}): {resp.text}")
    except Exception as exc:
        print(f"[WARN] Could not reach backend {BACKEND_URL}: {exc}")


def process_packet(pkt) -> None:
    from scapy.all import DNSQR, ICMP, IP, TCP, UDP

    if IP not in pkt:
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else ("ICMP" if ICMP in pkt else "OTHER"))
    dst_port = int(pkt[TCP].dport) if TCP in pkt else (int(pkt[UDP].dport) if UDP in pkt else 0)
    pkt_len = len(pkt)
    now = time.time()

    key = (src_ip, dst_ip, dst_port, proto)
    st = flow_cache[key]
    if st["packet_count"] > 0:
        st["iats"].append(max(now - st["last_time"], 0.0001))
    st["last_time"] = now
    st["packet_count"] += 1
    st["byte_count"] += pkt_len
    st["packet_sizes"].append(pkt_len)

    if TCP in pkt:
        flags = str(pkt[TCP].flags)
        if "S" in flags:
            st["syn_count"] += 1
            if "A" not in flags:
                st["syn_no_ack_count"] += 1
        if "R" in flags:
            st["rst_count"] += 1
    if UDP in pkt:
        st["udp_count"] += 1
        if pkt.haslayer(DNSQR):
            try:
                qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                if qname:
                    st["dns_domain"] = qname
            except Exception:
                pass
    if ICMP in pkt:
        st["icmp_count"] += 1

    if st["packet_count"] >= 5 or (now - st["start_time"]) >= 1.0:
        _emit_flow(key, st)
        del flow_cache[key]

    if len(flow_cache) > 2000:
        flow_cache.clear()


def main() -> None:
    try:
        from scapy.all import sniff
    except ImportError:
        print("[ERROR] Scapy is not installed. Run: pip install scapy httpx python-dotenv")
        return

    print("=" * 65)
    print("  DiodeGuard Live Capture Agent (Real Network Telemetry)")
    print("=" * 65)
    print(f"Backend Target : {BACKEND_URL}/flows/ingest")
    print(f"Interface      : {INTERFACE or 'DEFAULT'}")
    print("Press Ctrl + C to stop.\n")

    try:
        sniff(iface=INTERFACE, prn=process_packet, store=False)
    except KeyboardInterrupt:
        print("\n[LiveAgent] Stopped by user.")
    except Exception as exc:
        print(f"\n[ERROR] Capture failed: {exc}")
        print("Ensure Npcap (Windows) or libpcap (Linux) is installed and run as Administrator/root.")


if __name__ == "__main__":
    main()
