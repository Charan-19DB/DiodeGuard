"""
In-memory 60-second sliding-window state per source IP.

READ-ONLY PASSIVE MONITORING GUARANTEE:
This module only reads unidirectional flow records received from the monitoring
enclave. No packets, probes, or acknowledgments are ever transmitted back to
the source network.
"""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
import math
import time
from typing import Deque, Dict, Tuple


@dataclass
class WindowSample:
    recorded_at: float
    destination_port: int
    inter_arrival_time: float


class SlidingWindowTracker:
    """Tracks the last 60 seconds of unidirectional flow telemetry per source_ip."""

    def __init__(self, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._windows: Dict[str, Deque[WindowSample]] = defaultdict(deque)

    def record_and_compute(
        self,
        source_ip: str,
        destination_port: int,
        inter_arrival_time: float,
    ) -> Tuple[float, float, bool]:
        """Record a flow and return (port_entropy_60s, beaconing_cv_60s, beaconing_flagged)."""
        stats = self.record_and_stats(source_ip, destination_port, inter_arrival_time)
        return stats["port_entropy_60s"], stats["beaconing_cv_60s"], stats["beaconing_flagged"]

    def record_and_stats(
        self,
        source_ip: str,
        destination_port: int,
        inter_arrival_time: float,
    ) -> Dict[str, float | int | bool]:
        now = time.monotonic()
        dq = self._windows[source_ip]
        dq.append(
            WindowSample(
                recorded_at=now,
                destination_port=destination_port,
                inter_arrival_time=inter_arrival_time,
            )
        )

        cutoff = now - self.window_seconds
        while dq and dq[0].recorded_at < cutoff:
            dq.popleft()

        # Bound memory for 24/7 operation by pruning expired source IPs
        if len(self._windows) > 5000:
            stale_ips = [
                ip for ip, samples in self._windows.items()
                if not samples or samples[-1].recorded_at < cutoff
            ]
            for ip in stale_ips:
                del self._windows[ip]

        ports = [s.destination_port for s in dq]
        iats = [s.inter_arrival_time for s in dq]
        port_entropy = self._shannon_entropy(ports)
        iat_mean = sum(iats) / len(iats) if iats else 0.0
        iat_std = self._std(iats, iat_mean)
        cv = (iat_std / iat_mean) if (len(iats) >= 2 and iat_mean > 1e-9) else 1.0
        beaconing_flagged = len(dq) >= 3 and cv < 0.05

        return {
            "port_entropy_60s": round(port_entropy, 4),
            "beaconing_cv_60s": round(cv, 4),
            "beaconing_flagged": beaconing_flagged,
            "unique_dst_ports": len(set(ports)),
            "flow_count_window": len(dq),
            "iat_mean": round(iat_mean, 4),
            "iat_std": round(iat_std, 4),
        }

    @staticmethod
    def _shannon_entropy(values: list[int]) -> float:
        n = len(values)
        if n <= 1:
            return 0.0
        counts = Counter(values)
        entropy = 0.0
        for count in counts.values():
            p = count / n
            entropy -= p * math.log2(p)
        return max(0.0, entropy)

    @staticmethod
    def _std(values: list[float], mean: float) -> float:
        if len(values) < 2:
            return 0.0
        variance = sum((v - mean) ** 2 for v in values) / len(values)
        return math.sqrt(variance)


sliding_window = SlidingWindowTracker(window_seconds=60.0)
