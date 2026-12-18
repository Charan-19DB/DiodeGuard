"""
Dataset Preparation Script
Loads real benchmark datasets from datasets/raw/ when available, cleans them,
maps them to DiodeGuard's canonical feature schemas, and saves processed
.parquet files ready for model training. Falls back to synthetic generators if
raw files are absent.

Real datasets supported in datasets/raw/:
- CICIDS2017 (DDoS, PortScan/Recon, Botnet)
- UNSW-NB15 (Data Exfiltration / anomalies)
- DGA Domains Dataset (DGA / DNS tunneling)
- Malware Detection Dataset (Encrypted / behavioral malware proxy)

Usage:
    python scripts/prepare_datasets.py
"""

import sys
import pandas as pd
import numpy as np
from pathlib import Path
from tqdm import tqdm

sys.path.insert(0, str(Path(__file__).parent.parent))
from scripts.feature_engineering import (
    DDOS_FEATURES, BOTNET_FEATURES, DGA_FEATURES,
    ENCRYPTED_MALWARE_FEATURES, RECON_FEATURES, EXFIL_FEATURES,
    extract_domain_features,
)

RAW_DIR = Path("datasets/raw")
PROCESSED_DIR = Path("datasets/processed")
PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
RAW_DIR.mkdir(parents=True, exist_ok=True)


def _clean_numeric(df: pd.DataFrame) -> pd.DataFrame:
    """Replace infinities with NaN and fill NaNs with 0."""
    return df.replace([np.inf, -np.inf], np.nan).fillna(0.0)


def _balanced_sample(df: pd.DataFrame, max_per_class: int = 25000, seed: int = 42) -> pd.DataFrame:
    """Cap each class to max_per_class for fast, balanced training."""
    parts = []
    for _, grp in df.groupby("label"):
        if len(grp) > max_per_class:
            parts.append(grp.sample(n=max_per_class, random_state=seed))
        else:
            parts.append(grp)
    return pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=seed)


# ---------------------------------------------------------------------------
# Real Dataset Loaders
# ---------------------------------------------------------------------------

def load_ddos_real(seed: int = 42) -> pd.DataFrame | None:
    path = RAW_DIR / "cicids2017" / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
    if not path.exists():
        return None
    print(f"  [ddos] Loading real CICIDS2017: {path.name}")
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()

    total_pkts = (df["Total Fwd Packets"] + df["Total Backward Packets"]).clip(lower=1)
    dst_port_probs = df["Destination Port"].value_counts(normalize=True)
    dst_port_ent = -np.log2(df["Destination Port"].map(dst_port_probs).clip(lower=1e-9))

    out = pd.DataFrame({
        "packets_per_sec": pd.to_numeric(df["Flow Packets/s"], errors="coerce"),
        "bytes_per_sec": pd.to_numeric(df["Flow Bytes/s"], errors="coerce"),
        "src_ip_entropy": 0.5,
        "dst_port_entropy": dst_port_ent,
        "flow_duration": pd.to_numeric(df["Flow Duration"], errors="coerce") / 1e6,
        "packet_size_mean": pd.to_numeric(df["Packet Length Mean"], errors="coerce"),
        "packet_size_std": pd.to_numeric(df["Packet Length Std"], errors="coerce"),
        "syn_ratio": pd.to_numeric(df["SYN Flag Count"], errors="coerce") / total_pkts,
        "udp_ratio": 0.0,
        "icmp_ratio": 0.0,
        "label": (df["Label"].str.strip() != "BENIGN").astype(int),
    })
    out = _clean_numeric(out)
    return _balanced_sample(out, max_per_class=25000, seed=seed)


def load_botnet_real(seed: int = 42) -> pd.DataFrame | None:
    path = RAW_DIR / "cicids2017" / "Friday-WorkingHours-Morning.pcap_ISCX.csv"
    if not path.exists():
        return None
    print(f"  [botnet] Loading real CICIDS2017: {path.name}")
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()

    iat_mean = pd.to_numeric(df["Flow IAT Mean"], errors="coerce").clip(lower=0) / 1e6
    iat_std = pd.to_numeric(df["Flow IAT Std"], errors="coerce").clip(lower=0) / 1e6

    out = pd.DataFrame({
        "inter_arrival_mean": iat_mean,
        "inter_arrival_std": iat_std,
        "inter_arrival_cv": iat_std / iat_mean.clip(lower=1e-6),
        "flow_duration": pd.to_numeric(df["Flow Duration"], errors="coerce") / 1e6,
        "bytes_per_pkt": pd.to_numeric(df["Average Packet Size"], errors="coerce"),
        "dst_port": pd.to_numeric(df["Destination Port"], errors="coerce"),
        "unique_dst_ports_per_src": 1.0,
        "flow_count_per_src_5min": pd.to_numeric(df["Subflow Fwd Packets"], errors="coerce"),
        "label": (df["Label"].str.strip() == "Bot").astype(int),
    })
    out = _clean_numeric(out)
    return _balanced_sample(out, max_per_class=10000, seed=seed)


def load_recon_real(seed: int = 42) -> pd.DataFrame | None:
    path = RAW_DIR / "cicids2017" / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
    if not path.exists():
        return None
    print(f"  [recon] Loading real CICIDS2017: {path.name}")
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()

    total_pkts = (df["Total Fwd Packets"] + df["Total Backward Packets"]).clip(lower=1)
    fwd_pkts = df["Total Fwd Packets"].clip(lower=1)
    syn_no_ack = ((df["SYN Flag Count"] - df["ACK Flag Count"]) / fwd_pkts).clip(lower=0.0, upper=1.0)

    out = pd.DataFrame({
        "unique_dst_ports": pd.to_numeric(df["Subflow Fwd Packets"], errors="coerce"),
        "unique_dst_ips": 1.0,
        "syn_no_ack_ratio": syn_no_ack,
        "flow_duration": pd.to_numeric(df["Flow Duration"], errors="coerce") / 1e6,
        "packets_per_sec": pd.to_numeric(df["Flow Packets/s"], errors="coerce"),
        "rst_ratio": pd.to_numeric(df["RST Flag Count"], errors="coerce") / total_pkts,
        "scan_rate": pd.to_numeric(df["Fwd Packets/s"], errors="coerce"),
        "bytes_per_pkt": pd.to_numeric(df["Average Packet Size"], errors="coerce"),
        "label": (df["Label"].str.strip() != "BENIGN").astype(int),
    })
    out = _clean_numeric(out)
    return _balanced_sample(out, max_per_class=25000, seed=seed)


def load_dga_real(seed: int = 42) -> pd.DataFrame | None:
    path = RAW_DIR / "dga" / "dga_data.csv"
    if not path.exists():
        return None
    print(f"  [dga] Loading real DGA dataset: {path.name}")
    df = pd.read_csv(path, low_memory=False)
    df["label"] = (df["isDGA"].astype(str).str.strip().str.lower() == "dga").astype(int)
    df = _balanced_sample(df, max_per_class=25000, seed=seed)

    vowels = set("aeiou")
    rows = []
    for _, row in df.iterrows():
        host = str(row.get("host", row.get("domain", "")))
        dom = str(row.get("domain", host))
        feats = extract_domain_features(dom)
        vowel_ratio = sum(c in vowels for c in dom.lower()) / max(len(dom), 1)
        feats["n_gram_score"] = min(1.0, vowel_ratio * 2.5)
        feats["subdomain_count"] = float(host.count("."))
        feats["query_type_numeric"] = 1.0
        feats["ttl_mean"] = 300.0
        feats["response_size"] = 128.0
        feats["label"] = int(row["label"])
        rows.append(feats)
    return _clean_numeric(pd.DataFrame(rows))


def load_exfil_real(seed: int = 42) -> pd.DataFrame | None:
    train_path = RAW_DIR / "unsw_nb15" / "UNSW_NB15_training-set.parquet"
    test_path = RAW_DIR / "unsw_nb15" / "UNSW_NB15_testing-set.parquet"
    if not train_path.exists():
        return None
    print(f"  [exfil] Loading real UNSW-NB15: {train_path.name}")
    dfs = [pd.read_parquet(train_path)]
    if test_path.exists():
        dfs.append(pd.read_parquet(test_path))
    df = pd.concat(dfs, ignore_index=True)

    sbytes = pd.to_numeric(df["sbytes"], errors="coerce").clip(lower=0)
    dbytes = pd.to_numeric(df["dbytes"], errors="coerce").clip(lower=0)
    smean = pd.to_numeric(df["smean"], errors="coerce").clip(lower=0)
    sload = pd.to_numeric(df["sload"], errors="coerce").clip(lower=0)

    out = pd.DataFrame({
        "upload_bytes": sbytes,
        "download_bytes": dbytes,
        "upload_download_ratio": sbytes / (dbytes + 1.0),
        "session_duration": pd.to_numeric(df["dur"], errors="coerce").clip(lower=0),
        "bytes_per_sec": sload / 8.0,
        "entropy_payload": np.log2(smean.clip(lower=1.0) + 1.0),
        "dns_query_length_mean": np.where(df["service"].astype(str) == "dns", smean, 0.0),
        "http_post_ratio": (pd.to_numeric(df["ct_flw_http_mthd"], errors="coerce").fillna(0) > 0).astype(float),
        "unique_domains": pd.to_numeric(df["ct_src_dport_ltm"], errors="coerce"),
        "label": pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int),
    })
    out = _clean_numeric(out)
    return _balanced_sample(out, max_per_class=25000, seed=seed)


def load_encrypted_malware_real(seed: int = 42) -> pd.DataFrame | None:
    path = RAW_DIR / "malware" / "Malware Detection Dataset" / "Malware Detection Dataset.csv"
    if not path.exists():
        return None
    print(f"  [encrypted_malware] Loading real Malware dataset: {path.name}")
    df = pd.read_csv(path, low_memory=False)
    df["label"] = (df["label"].astype(str).str.strip().str.lower() == "malware").astype(int)
    df = _balanced_sample(df, max_per_class=25000, seed=seed)

    sig_valid = pd.to_numeric(df["signature_valid"], errors="coerce").fillna(0)
    net_conns = pd.to_numeric(df["network_connections"], errors="coerce").fillna(0)
    fsize = pd.to_numeric(df["file_size_bytes"], errors="coerce").fillna(0)

    out = pd.DataFrame({
        "tls_version_numeric": np.where(sig_valid == 1, 4.0, 2.0),
        "ja3_known_bad": (pd.to_numeric(df["has_packed_sections"], errors="coerce").fillna(0) > 0).astype(float),
        "cert_validity_days": np.where(sig_valid == 1, 365.0, 15.0),
        "cert_self_signed": (sig_valid == 0).astype(float),
        "sni_entropy": pd.to_numeric(df["entropy"], errors="coerce"),
        "bytes_per_sec": fsize / np.maximum(net_conns, 1.0),
        "packet_size_mean": (fsize / 1000.0).clip(upper=1500.0),
        "packet_size_std": pd.to_numeric(df["api_call_count"], errors="coerce"),
        "session_duration": net_conns * 30.0,
        "resumption_flag": (pd.to_numeric(df["persistence_behavior"], errors="coerce").fillna(0) > 0).astype(float),
        "label": df["label"].astype(int),
    })
    return _clean_numeric(out)


# ---------------------------------------------------------------------------
# Synthetic fallback generators (used when raw datasets are not present)
# ---------------------------------------------------------------------------

def generate_ddos_synthetic(n_benign=5000, n_attack=3000, seed=42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    benign = pd.DataFrame({
        "packets_per_sec": rng.uniform(1, 200, n_benign),
        "bytes_per_sec": rng.uniform(100, 50000, n_benign),
        "src_ip_entropy": rng.uniform(0.0, 0.5, n_benign),
        "dst_port_entropy": rng.uniform(0.0, 0.3, n_benign),
        "flow_duration": rng.uniform(0.5, 60, n_benign),
        "packet_size_mean": rng.uniform(200, 1400, n_benign),
        "packet_size_std": rng.uniform(10, 200, n_benign),
        "syn_ratio": rng.uniform(0.01, 0.2, n_benign),
        "udp_ratio": rng.uniform(0.0, 0.3, n_benign),
        "icmp_ratio": rng.uniform(0.0, 0.05, n_benign),
        "label": 0,
    })
    attack = pd.DataFrame({
        "packets_per_sec": rng.uniform(5000, 30000, n_attack),
        "bytes_per_sec": rng.uniform(1e6, 1e8, n_attack),
        "src_ip_entropy": rng.uniform(0.7, 1.0, n_attack),
        "dst_port_entropy": rng.uniform(0.0, 0.1, n_attack),
        "flow_duration": rng.uniform(0.01, 5, n_attack),
        "packet_size_mean": rng.uniform(40, 80, n_attack),
        "packet_size_std": rng.uniform(0, 10, n_attack),
        "syn_ratio": rng.uniform(0.7, 1.0, n_attack),
        "udp_ratio": rng.uniform(0.6, 1.0, n_attack),
        "icmp_ratio": rng.uniform(0.0, 0.9, n_attack),
        "label": 1,
    })
    return pd.concat([benign, attack], ignore_index=True).sample(frac=1, random_state=seed)


def generate_botnet_synthetic(n_benign=5000, n_attack=2000, seed=42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    benign = pd.DataFrame({
        "inter_arrival_mean": rng.uniform(0.1, 30, n_benign),
        "inter_arrival_std": rng.uniform(0.5, 15, n_benign),
        "inter_arrival_cv": rng.uniform(0.1, 2.0, n_benign),
        "flow_duration": rng.uniform(1, 300, n_benign),
        "bytes_per_pkt": rng.uniform(100, 1400, n_benign),
        "dst_port": rng.choice([80, 443, 8080, 53, 22, 25], n_benign),
        "unique_dst_ports_per_src": rng.integers(1, 10, n_benign),
        "flow_count_per_src_5min": rng.integers(1, 50, n_benign),
        "label": 0,
    })
    attack = pd.DataFrame({
        "inter_arrival_mean": rng.uniform(55, 65, n_attack),
        "inter_arrival_std": rng.uniform(0.1, 2, n_attack),
        "inter_arrival_cv": rng.uniform(0.001, 0.05, n_attack),
        "flow_duration": rng.uniform(0.5, 5, n_attack),
        "bytes_per_pkt": rng.uniform(64, 256, n_attack),
        "dst_port": rng.choice([6667, 4444, 1337, 9001], n_attack),
        "unique_dst_ports_per_src": rng.integers(1, 3, n_attack),
        "flow_count_per_src_5min": rng.integers(1, 6, n_attack),
        "label": 1,
    })
    return pd.concat([benign, attack], ignore_index=True).sample(frac=1, random_state=seed)


def generate_dga_synthetic(n_benign=5000, n_attack=3000, seed=42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    benign_domains = [
        "google.com", "facebook.com", "amazon.com", "youtube.com",
        "microsoft.com", "apple.com", "twitter.com", "linkedin.com",
    ] * (n_benign // 8 + 1)
    benign_domains = benign_domains[:n_benign]
    chars = list("abcdefghijklmnopqrstuvwxyz0123456789")
    dga_domains = ["".join(rng.choice(chars, rng.integers(12, 32))) + ".com" for _ in range(n_attack)]
    rows = []
    for d, label in [(benign_domains, 0), (dga_domains, 1)]:
        for domain in d:
            f = extract_domain_features(domain)
            f["n_gram_score"] = rng.uniform(0.7, 1.0) if label == 0 else rng.uniform(0.0, 0.3)
            f["subdomain_count"] = rng.integers(0, 3) if label == 0 else rng.integers(0, 2)
            f["query_type_numeric"] = 1
            f["ttl_mean"] = rng.uniform(300, 86400) if label == 0 else rng.uniform(30, 300)
            f["response_size"] = rng.uniform(50, 500) if label == 0 else rng.uniform(10, 100)
            f["label"] = label
            rows.append(f)
    return pd.DataFrame(rows).sample(frac=1, random_state=seed)


def generate_recon_synthetic(n_benign=5000, n_attack=2000, seed=42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    benign = pd.DataFrame({
        "unique_dst_ports": rng.integers(1, 5, n_benign),
        "unique_dst_ips": rng.integers(1, 10, n_benign),
        "syn_no_ack_ratio": rng.uniform(0.0, 0.1, n_benign),
        "flow_duration": rng.uniform(1, 60, n_benign),
        "packets_per_sec": rng.uniform(1, 100, n_benign),
        "rst_ratio": rng.uniform(0.0, 0.05, n_benign),
        "scan_rate": rng.uniform(0.0, 2, n_benign),
        "bytes_per_pkt": rng.uniform(200, 1400, n_benign),
        "label": 0,
    })
    attack = pd.DataFrame({
        "unique_dst_ports": rng.integers(100, 65535, n_attack),
        "unique_dst_ips": rng.integers(1, 256, n_attack),
        "syn_no_ack_ratio": rng.uniform(0.7, 1.0, n_attack),
        "flow_duration": rng.uniform(0.001, 2, n_attack),
        "packets_per_sec": rng.uniform(200, 5000, n_attack),
        "rst_ratio": rng.uniform(0.3, 1.0, n_attack),
        "scan_rate": rng.uniform(10, 1000, n_attack),
        "bytes_per_pkt": rng.uniform(40, 80, n_attack),
        "label": 1,
    })
    return pd.concat([benign, attack], ignore_index=True).sample(frac=1, random_state=seed)


def generate_exfil_synthetic(n_benign=5000, n_attack=2000, seed=42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    benign = pd.DataFrame({
        "upload_bytes": rng.uniform(100, 50000, n_benign),
        "download_bytes": rng.uniform(1000, 500000, n_benign),
        "upload_download_ratio": rng.uniform(0.01, 0.5, n_benign),
        "session_duration": rng.uniform(1, 300, n_benign),
        "bytes_per_sec": rng.uniform(100, 50000, n_benign),
        "entropy_payload": rng.uniform(3.0, 6.0, n_benign),
        "dns_query_length_mean": rng.uniform(5, 30, n_benign),
        "http_post_ratio": rng.uniform(0.0, 0.2, n_benign),
        "unique_domains": rng.integers(1, 20, n_benign),
        "label": 0,
    })
    attack = pd.DataFrame({
        "upload_bytes": rng.uniform(1e6, 1e9, n_attack),
        "download_bytes": rng.uniform(100, 5000, n_attack),
        "upload_download_ratio": rng.uniform(5, 1000, n_attack),
        "session_duration": rng.uniform(60, 3600, n_attack),
        "bytes_per_sec": rng.uniform(10000, 1e6, n_attack),
        "entropy_payload": rng.uniform(7.0, 8.0, n_attack),
        "dns_query_length_mean": rng.uniform(50, 200, n_attack),
        "http_post_ratio": rng.uniform(0.7, 1.0, n_attack),
        "unique_domains": rng.integers(1, 5, n_attack),
        "label": 1,
    })
    return pd.concat([benign, attack], ignore_index=True).sample(frac=1, random_state=seed)


def generate_encrypted_malware_synthetic(n_benign=5000, n_attack=2000, seed=42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    benign = pd.DataFrame({
        "tls_version_numeric": rng.choice([3, 4], n_benign),
        "ja3_known_bad": rng.choice([0], n_benign),
        "cert_validity_days": rng.uniform(30, 825, n_benign),
        "cert_self_signed": rng.choice([0], n_benign),
        "sni_entropy": rng.uniform(2.0, 4.0, n_benign),
        "bytes_per_sec": rng.uniform(500, 100000, n_benign),
        "packet_size_mean": rng.uniform(400, 1400, n_benign),
        "packet_size_std": rng.uniform(50, 300, n_benign),
        "session_duration": rng.uniform(5, 600, n_benign),
        "resumption_flag": rng.choice([0, 1], n_benign),
        "label": 0,
    })
    attack = pd.DataFrame({
        "tls_version_numeric": rng.choice([1, 2], n_attack),
        "ja3_known_bad": rng.choice([0, 1], n_attack, p=[0.3, 0.7]),
        "cert_validity_days": rng.uniform(1, 30, n_attack),
        "cert_self_signed": rng.choice([0, 1], n_attack, p=[0.2, 0.8]),
        "sni_entropy": rng.uniform(4.5, 8.0, n_attack),
        "bytes_per_sec": rng.uniform(100, 5000, n_attack),
        "packet_size_mean": rng.uniform(64, 200, n_attack),
        "packet_size_std": rng.uniform(0, 30, n_attack),
        "session_duration": rng.uniform(3600, 86400, n_attack),
        "resumption_flag": rng.choice([0], n_attack),
        "label": 1,
    })
    return pd.concat([benign, attack], ignore_index=True).sample(frac=1, random_state=seed)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

PIPELINES = {
    "ddos": (load_ddos_real, generate_ddos_synthetic, DDOS_FEATURES),
    "botnet": (load_botnet_real, generate_botnet_synthetic, BOTNET_FEATURES),
    "dga": (load_dga_real, generate_dga_synthetic, DGA_FEATURES),
    "recon": (load_recon_real, generate_recon_synthetic, RECON_FEATURES),
    "exfil": (load_exfil_real, generate_exfil_synthetic, EXFIL_FEATURES),
    "encrypted_malware": (load_encrypted_malware_real, generate_encrypted_malware_synthetic, ENCRYPTED_MALWARE_FEATURES),
}


def main():
    print("=" * 60)
    print("DiodeGuard — Dataset Preparation (Real + Fallback)")
    print("=" * 60)
    for name, (real_loader, synth_gen, required_cols) in tqdm(PIPELINES.items(), desc="Preparing datasets"):
        df = real_loader()
        source = "REAL"
        if df is None:
            print(f"  [{name}] Raw dataset not found — using synthetic fallback")
            df = synth_gen()
            source = "SYNTHETIC"
        df = df[required_cols + ["label"]]
        out_path = PROCESSED_DIR / f"{name}_features.parquet"
        df.to_parquet(out_path, index=False)
        print(f"  [{name}] {len(df)} rows ({source}) → {out_path}")
    print("\n✅ All datasets prepared. Run: python models/train_all.py")


if __name__ == "__main__":
    main()