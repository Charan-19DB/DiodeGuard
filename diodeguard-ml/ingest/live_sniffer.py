"""
DiodeGuard — Live Promiscuous Network Sniffer (Option A)
Captures real-time packet traffic from physical/virtual network adapters (Wi-Fi, Ethernet, SPAN),
computes unidirectional flow features, and publishes them to the Kafka broker.
"""

import os
import sys
import time
import math
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()
sys.path.insert(0, str(Path(__file__).parent.parent))

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP", "localhost:9092")
KAFKA_TOPIC = os.getenv("KAFKA_TOPIC", "diodeguard-flows")
INTERFACE = os.getenv("SNIFFER_INTERFACE", None)

try:
    from kafka import KafkaProducer
    import json
    producer = KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
    )
    print(f"[LiveSniffer] ✅ Connected to Kafka broker at {KAFKA_BOOTSTRAP}")
except Exception as e:
    print(f"[LiveSniffer] ⚠️ Kafka connection failed ({e}). Outputting to console only.")
    producer = None


def compute_entropy(string_val: str) -> float:
    """Calculate Shannon entropy for domain, port, or IP randomness."""
    if not string_val:
        return 0.0
    prob = [float(string_val.count(c)) / len(string_val) for c in dict.fromkeys(list(string_val))]
    return float(-sum([p * math.log(p) / math.log(2.0) for p in prob]))


# Flow aggregation buffer: (src_ip, dst_ip, src_port, dst_port, protocol) -> stats
flow_cache = defaultdict(lambda: {
    "packet_count": 0,
    "byte_count": 0,
    "syn_count": 0,
    "udp_count": 0,
    "start_time": time.time(),
    "last_time": time.time(),
    "packet_sizes": [],
})


def process_packet(pkt):
    """Callback executed by Scapy for every live packet captured on the wire."""
    try:
        from scapy.all import IP, TCP, UDP, ICMP
    except ImportError:
        return

    if IP not in pkt:
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else ("ICMP" if ICMP in pkt else "OTHER"))
    src_port = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else 0)
    dst_port = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)
    pkt_len = len(pkt)
    now = time.time()

    flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
    stats = flow_cache[flow_key]

    stats["packet_count"] += 1
    stats["byte_count"] += pkt_len
    stats["packet_sizes"].append(pkt_len)
    stats["last_time"] = now

    if TCP in pkt and pkt[TCP].flags == "S":
        stats["syn_count"] += 1
    if UDP in pkt:
        stats["udp_count"] += 1

    # Emit flow when buffer reaches threshold or every 0.5s
    duration = max(now - stats["start_time"], 0.001)
    if stats["packet_count"] >= 3 or duration >= 0.5:
        sizes = stats["packet_sizes"]
        mean_size = sum(sizes) / max(len(sizes), 1)
        variance = sum((s - mean_size) ** 2 for s in sizes) / max(len(sizes), 1)
        std_size = math.sqrt(variance)

        flow_record = {
            "flow_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "packets_per_sec": stats["packet_count"] / duration,
            "bytes_per_sec": stats["byte_count"] / duration,
            "syn_ratio": stats["syn_count"] / max(stats["packet_count"], 1),
            "udp_ratio": stats["udp_count"] / max(stats["packet_count"], 1),
            "icmp_ratio": 1.0 if ICMP in pkt else 0.0,
            "src_ip_entropy": compute_entropy(src_ip),
            "dst_port_entropy": compute_entropy(str(dst_port)),
            "flow_duration": duration,
            "packet_size_mean": mean_size,
            "packet_size_std": std_size,
        }

        if producer is not None:
            producer.send(KAFKA_TOPIC, value=flow_record)
        else:
            print(f"[LiveFlow] {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({proto}) | {pkt_len} bytes")

        # Reset cache for this key
        del flow_cache[flow_key]

    # Clean old cache entries
    if len(flow_cache) > 2000:
        flow_cache.clear()


def list_interfaces():
    """Utility to print available network interfaces."""
    try:
        from scapy.all import get_if_list, conf
        print("\nAvailable Network Interfaces:")
        for idx, iface in enumerate(get_if_list()):
            print(f"  [{idx}] {iface}")
        print()
    except Exception as e:
        print(f"Could not list interfaces: {e}")


def main():
    try:
        from scapy.all import sniff
    except ImportError:
        print("[LiveSniffer ERROR] Scapy is not installed. Run: pip install scapy")
        return

    print("=" * 65)
    print("  🛡️  DiodeGuard Live Promiscuous Network Sniffer (Option A)")
    print("=" * 65)
    list_interfaces()

    target_iface = INTERFACE
    print(f"[*] Starting live capture on interface: {target_iface or 'DEFAULT (Promiscuous mode)'}")
    print("[*] Press Ctrl + C to stop.\n")

    try:
        sniff(iface=target_iface, prn=process_packet, store=False)
    except KeyboardInterrupt:
        print("\n[LiveSniffer] Sniffer stopped by user.")
    except Exception as e:
        print(f"\n[LiveSniffer ERROR] Packet capture failed: {e}")
        print("\nTip: Make sure Npcap (Windows) or libpcap (Linux) is installed and running with admin privileges.")


if __name__ == "__main__":
    main()
