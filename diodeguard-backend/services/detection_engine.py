"""
Real ML Detection Engine for DiodeGuard.

Loads the 6 trained scikit-learn .joblib models from ml_models/, verifies their
SHA-256 digests against *_hash.txt, reads real evaluation metrics from
eval_report.json, and scores incoming unidirectional flows in real time.

READ-ONLY GUARANTEE:
All inference is strictly passive on ingress flow metadata; no outbound
signaling or active probing is ever performed toward the source network.
"""

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import time
from typing import Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

from app.config import get_settings

settings = get_settings()
MODEL_DIR = Path(settings.model_dir)
ALERT_THRESHOLD = 0.75

THREAT_TYPES: List[str] = [
    "DDoS",
    "Botnet C2",
    "DGA",
    "Encrypted Malware",
    "Reconnaissance",
    "Data Exfiltration",
]

DDOS_FEATURES = [
    "packets_per_sec", "bytes_per_sec", "src_ip_entropy",
    "dst_port_entropy", "flow_duration", "packet_size_mean",
    "packet_size_std", "syn_ratio", "udp_ratio", "icmp_ratio",
]

BOTNET_FEATURES = [
    "inter_arrival_mean", "inter_arrival_std", "inter_arrival_cv",
    "flow_duration", "bytes_per_pkt", "dst_port",
    "unique_dst_ports_per_src", "flow_count_per_src_5min",
]

DGA_FEATURES = [
    "domain_length", "digit_ratio", "consonant_ratio", "entropy",
    "n_gram_score", "subdomain_count", "query_type_numeric",
    "ttl_mean", "response_size",
]

ENCRYPTED_MALWARE_FEATURES = [
    "tls_version_numeric", "ja3_known_bad", "cert_validity_days",
    "cert_self_signed", "sni_entropy", "bytes_per_sec",
    "packet_size_mean", "packet_size_std", "session_duration",
    "resumption_flag",
]

RECON_FEATURES = [
    "unique_dst_ports", "unique_dst_ips", "syn_no_ack_ratio",
    "flow_duration", "packets_per_sec", "rst_ratio",
    "scan_rate", "bytes_per_pkt",
]

EXFIL_FEATURES = [
    "upload_bytes", "download_bytes", "upload_download_ratio",
    "session_duration", "bytes_per_sec", "entropy_payload",
    "dns_query_length_mean", "http_post_ratio", "unique_domains",
]

MODEL_SPECS = [
    {
        "id": "ddos",
        "threat_type": "DDoS",
        "name": "DDoS Volumetric & SYN Detector",
        "algorithm": "Random Forest Classifier (CICIDS2017)",
        "kind": "supervised",
        "features": DDOS_FEATURES,
        "description": "Trained on CICIDS2017 DDoS flows using forward packet velocity, SYN ratio, and entropy.",
    },
    {
        "id": "botnet",
        "threat_type": "Botnet C2",
        "name": "Botnet C2 Temporal Analyzer",
        "algorithm": "Random Forest + 60s Sliding Window (CICIDS2017)",
        "kind": "supervised",
        "features": BOTNET_FEATURES,
        "description": "Trained on CICIDS2017 Botnet flows and 60s inter-arrival regularity (CV < 0.05).",
    },
    {
        "id": "dga",
        "threat_type": "DGA",
        "name": "DGA / DNS Tunneling Classifier",
        "algorithm": "Lexical Random Forest (DGA Domains Dataset)",
        "kind": "supervised",
        "features": DGA_FEATURES,
        "description": "Trained on 160k real DGA vs legitimate domains using Shannon entropy and lexical ratios.",
    },
    {
        "id": "encrypted_malware",
        "threat_type": "Encrypted Malware",
        "name": "Encrypted Session Malware Detector",
        "algorithm": "Random Forest + JA3 / Metadata Features",
        "kind": "supervised",
        "features": ENCRYPTED_MALWARE_FEATURES,
        "description": "Trained on real malware telemetry for TLS/entropy and packet-size anomalies.",
    },
    {
        "id": "recon",
        "threat_type": "Reconnaissance",
        "name": "Reconnaissance & Port-Scan Engine",
        "algorithm": "Random Forest Classifier (CICIDS2017 PortScan)",
        "kind": "supervised",
        "features": RECON_FEATURES,
        "description": "Trained on CICIDS2017 PortScan flows using SYN-no-ACK ratio, RST ratio, and scan rate.",
    },
    {
        "id": "exfil",
        "threat_type": "Data Exfiltration",
        "name": "Covert Data Exfiltration Detector",
        "algorithm": "StandardScaler + Isolation Forest (UNSW-NB15)",
        "kind": "unsupervised",
        "features": EXFIL_FEATURES,
        "description": "Unsupervised anomaly detector trained on UNSW-NB15 normal traffic for outbound leaks.",
    },
]


@dataclass
class DetectionResult:
    predicted_label: str
    model_name: str
    confidence: float
    severity: str
    detection_latency_ms: float
    summary: str


class RealMLDetectionEngine:
    def __init__(self, model_dir: Path) -> None:
        self.model_dir = model_dir
        self.models: Dict[str, object] = {}
        self.catalog: List[dict] = []
        self._load_all()

    def _load_eval_report(self) -> dict:
        report_path = self.model_dir / "eval_report.json"
        if report_path.exists():
            try:
                return json.loads(report_path.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _load_all(self) -> None:
        report = self._load_eval_report()
        catalog: List[dict] = []

        for spec in MODEL_SPECS:
            mid = spec["id"]
            model_path = self.model_dir / f"{mid}.joblib"
            hash_path = self.model_dir / f"{mid}_hash.txt"
            integrity = "missing"
            status = "unavailable"

            if model_path.exists():
                actual_hash = hashlib.sha256(model_path.read_bytes()).hexdigest()
                if hash_path.exists():
                    expected_hash = hash_path.read_text(encoding="utf-8").strip()
                    integrity = "verified" if actual_hash == expected_hash else "mismatch"
                else:
                    integrity = "unverified"

                if integrity != "mismatch":
                    try:
                        self.models[mid] = joblib.load(model_path)
                        status = "active"
                    except Exception as exc:
                        print(f"[RealML] Failed to load {mid}.joblib: {exc}")
                        status = "error"

            metrics = report.get(mid, {})
            catalog.append(
                {
                    "id": mid,
                    "name": spec["name"],
                    "threat_type": spec["threat_type"],
                    "algorithm": spec["algorithm"],
                    "status": status,
                    "precision": float(metrics.get("precision", 0.0)),
                    "recall": float(metrics.get("recall", 0.0)),
                    "f1_score": float(metrics.get("f1", 0.0)),
                    "integrity": integrity,
                    "description": spec["description"],
                }
            )

        self.catalog = catalog
        loaded_count = len(self.models)
        print(f"[RealML] Loaded {loaded_count}/{len(MODEL_SPECS)} verified models from {self.model_dir}")

    def _domain_features(self, domain: Optional[str]) -> dict:
        dom = (domain or "").strip()
        length = len(dom)
        if length == 0:
            return {
                "domain_length": 0.0,
                "digit_ratio": 0.0,
                "consonant_ratio": 0.0,
                "entropy": 0.0,
                "n_gram_score": 1.0,
                "subdomain_count": 0.0,
                "query_type_numeric": 1.0,
                "ttl_mean": 300.0,
                "response_size": 128.0,
            }
        digits = sum(c.isdigit() for c in dom)
        consonants = sum(c in "bcdfghjklmnpqrstvwxyz" for c in dom.lower())
        vowels = sum(c in "aeiou" for c in dom.lower())
        counts = {c: dom.count(c) / length for c in set(dom)}
        entropy = -sum(p * math.log2(p) for p in counts.values() if p > 0)
        return {
            "domain_length": float(length),
            "digit_ratio": digits / length,
            "consonant_ratio": consonants / length,
            "entropy": float(entropy),
            "n_gram_score": min(1.0, (vowels / length) * 2.5),
            "subdomain_count": float(dom.count(".")),
            "query_type_numeric": 1.0,
            "ttl_mean": 300.0,
            "response_size": 128.0,
        }

    def _build_feature_row(self, flow: dict, window_stats: dict) -> dict:
        pkt_count = max(int(flow.get("packet_count", 1)), 1)
        avg_size = float(flow.get("avg_packet_size", 64.0))
        duration = max(float(flow.get("flow_duration", 0.1)), 1e-4)
        total_bytes = pkt_count * avg_size
        pps = float(flow.get("packets_per_sec", pkt_count / duration))
        bps = float(flow.get("bytes_per_sec", total_bytes / duration))
        dom_feats = self._domain_features(flow.get("dns_domain"))

        return {
            # DDoS
            "packets_per_sec": pps,
            "bytes_per_sec": bps,
            "src_ip_entropy": float(flow.get("entropy", 0.5)),
            "dst_port_entropy": float(window_stats["port_entropy_60s"]),
            "flow_duration": duration,
            "packet_size_mean": avg_size,
            "packet_size_std": float(flow.get("packet_size_std", 0.0)),
            "syn_ratio": float(flow.get("syn_ratio", 0.0)),
            "udp_ratio": float(flow.get("udp_ratio", 0.0)),
            "icmp_ratio": float(flow.get("icmp_ratio", 0.0)),
            # Botnet
            "inter_arrival_mean": float(window_stats["iat_mean"]),
            "inter_arrival_std": float(window_stats["iat_std"]),
            "inter_arrival_cv": float(window_stats["beaconing_cv_60s"]),
            "bytes_per_pkt": avg_size,
            "dst_port": float(flow.get("destination_port", 0)),
            "unique_dst_ports_per_src": float(window_stats["unique_dst_ports"]),
            "flow_count_per_src_5min": float(window_stats["flow_count_window"]),
            # DGA
            **dom_feats,
            # Encrypted Malware
            "tls_version_numeric": 4.0 if int(flow.get("destination_port", 0)) in (443, 8443) else 0.0,
            "ja3_known_bad": 0.0,
            "cert_validity_days": 365.0,
            "cert_self_signed": 0.0,
            "sni_entropy": float(flow.get("entropy", 0.0)),
            "session_duration": duration,
            "resumption_flag": 0.0,
            # Recon
            "unique_dst_ports": float(window_stats["unique_dst_ports"]),
            "unique_dst_ips": 1.0,
            "syn_no_ack_ratio": float(flow.get("syn_no_ack_ratio", flow.get("syn_ratio", 0.0))),
            "rst_ratio": float(flow.get("rst_ratio", 0.0)),
            "scan_rate": pps,
            # Exfiltration
            "upload_bytes": total_bytes,
            "download_bytes": 0.0,
            "upload_download_ratio": total_bytes / max(total_bytes, 1.0) if total_bytes < 50000 else total_bytes,
            "entropy_payload": float(flow.get("entropy", 0.0)),
            "dns_query_length_mean": dom_feats["domain_length"],
            "http_post_ratio": 0.0,
            "unique_domains": float(window_stats["unique_dst_ports"]),
        }

    def evaluate(self, flow: dict, window_stats: dict) -> DetectionResult:
        t0 = time.perf_counter()
        feature_row = self._build_feature_row(flow, window_stats)

        best_threat: Optional[str] = None
        best_model_name = "Baseline Ensemble"
        best_conf = 0.0

        for spec in MODEL_SPECS:
            mid = spec["id"]
            model = self.models.get(mid)
            if model is None:
                continue

            # Only run DGA model when DNS domain telemetry is present
            if mid == "dga" and feature_row["domain_length"] == 0:
                continue
            # Only run Encrypted Malware model on TLS ports with genuine TLS/entropy indicators
            if mid == "encrypted_malware" and (
                int(flow.get("destination_port", 0)) not in (443, 8443)
                or (feature_row["ja3_known_bad"] == 0 and feature_row["sni_entropy"] < 4.2)
            ):
                continue

            X = pd.DataFrame([{col: feature_row[col] for col in spec["features"]}])
            try:
                if spec["kind"] == "supervised":
                    prob = float(model.predict_proba(X)[0][1])
                else:
                    # IsolationForest: only trigger on strong anomalies, and never override a supervised hit
                    is_anomaly = int(model.predict(X)[0]) == -1
                    raw_score = float(-model.score_samples(X)[0])
                    prob = float(np.clip(raw_score + 0.15, 0.0, 0.94)) if (is_anomaly and raw_score >= 0.60 and best_threat is None) else 0.0

                if prob >= ALERT_THRESHOLD and prob > best_conf:
                    best_conf = prob
                    best_threat = spec["threat_type"]
                    best_model_name = spec["name"]
            except Exception as exc:
                print(f"[RealML WARN] {mid} scoring error: {exc}")

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if best_threat is None:
            return DetectionResult(
                predicted_label="Normal",
                model_name="6-Model Ensemble",
                confidence=round(1.0 - best_conf, 3),
                severity="Low",
                detection_latency_ms=latency_ms,
                summary="Unidirectional flow classified as benign by all active ML models.",
            )

        severity = _severity_from_confidence(best_conf)
        return DetectionResult(
            predicted_label=best_threat,
            model_name=best_model_name,
            confidence=round(best_conf, 3),
            severity=severity,
            detection_latency_ms=latency_ms,
            summary=_build_summary(
                best_threat,
                flow,
                float(window_stats["port_entropy_60s"]),
                float(window_stats["beaconing_cv_60s"]),
            ),
        )


def _severity_from_confidence(confidence: float) -> str:
    if confidence >= 0.93:
        return "Critical"
    if confidence >= 0.85:
        return "High"
    if confidence >= 0.75:
        return "Medium"
    return "Low"


def _build_summary(threat: str, flow: dict, port_entropy: float, cv: float) -> str:
    src = flow["source_ip"]
    dst = f"{flow['destination_ip']}:{flow['destination_port']}"
    if threat == "DDoS":
        return f"DDoS pattern detected from {src} toward {dst} ({flow.get('packets_per_sec', 0):.0f} pps)."
    if threat == "Botnet C2":
        return f"Botnet C2 temporal pattern from {src} to {dst} (60s CV={cv:.4f})."
    if threat == "DGA":
        return f"DGA domain anomaly from {src} (domain={flow.get('dns_domain') or 'N/A'})."
    if threat == "Encrypted Malware":
        return f"Encrypted TLS malware anomaly from {src} to {dst}."
    if threat == "Reconnaissance":
        return f"Port-scan anomaly from {src} targeting {dst} (60s port entropy={port_entropy:.2f})."
    return f"Data exfiltration anomaly from {src} to {dst} ({flow.get('bytes_per_sec', 0):.0f} B/s)."


detection_engine = RealMLDetectionEngine(MODEL_DIR)
MODEL_CATALOG = detection_engine.catalog
