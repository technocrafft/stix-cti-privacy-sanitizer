import time
import random
import requests
from sanitizer import CTISanitizer

FEED_URL = "https://abuse.ch"

def fetch_live_iocs(limit: int = 100) -> list:
    """Fetches real malicious C2 IPs from Abuse.ch Feodo Tracker."""
    print(f"[*] Fetching live threat intelligence feed from Abuse.ch...")
    try:
        response = requests.get(FEED_URL, timeout=15)
        response.raise_for_status()
        data = response.json()
        return [entry["ip_address"] for entry in data[:limit] if "ip_address" in entry]
    except Exception as e:
        print(f"[!] Live fetch failed ({e}). Falling back to synthetic test IPs...")
        return [f"198.51.100.{i % 254 + 1}" for i in range(limit)]

def simulate_sensitive_alerts(ip_list: list) -> list:
    """Wraps real threat IPs with simulated confidential law enforcement metadata."""
    raw_alerts = []
    for idx, ip in enumerate(ip_list, start=1):
        raw_alerts.append({
            "internal_case_id": f"NDLEA-OPS-2026-{idx:04d}",
            "ioc_type": "ipv4-addr",
            "ioc_value": ip,
            "analyst_notes": (
                f"Botnet C2 traffic intercepted by internal gateway 10.14.{random.randint(1,254)}.{random.randint(1,254)}. "
                f"[SOURCE: Confidential Taskforce Unit-{idx % 5}] "
                f"Verify with analyst.unit{idx % 5}@enforcement.gov.ng before external dissemination."
            )
        })
    return raw_alerts

def run_benchmark(sample_size: int = 100):
    live_ips = fetch_live_iocs(limit=sample_size)
    raw_alerts = simulate_sensitive_alerts(live_ips)
    actual_count = len(raw_alerts)

    sanitizer = CTISanitizer(agency_name="National Law Enforcement Cyber Unit")

    print(f"[*] Running sanitization & STIX 2.1 serialization benchmark on {actual_count} alerts...")
    start_time = time.perf_counter()

    sanitized_indicators = [sanitizer.process_raw_alert(alert) for alert in raw_alerts]

    end_time = time.perf_counter()
    total_time_ms = (end_time - start_time) * 1000
    avg_latency_ms = total_time_ms / actual_count

    # Verify 0% PII leakage in sanitized output
    leaks = 0
    for ind in sanitized_indicators:
        desc = ind.description
        if "@enforcement.gov.ng" in desc or "10.14." in desc or "Confidential Taskforce" in desc:
            leaks += 1

    redaction_accuracy = ((actual_count - leaks) / actual_count) * 100

    print("\n" + "=" * 52)
    print("       CTI SANITIZATION BENCHMARK RESULTS")
    print("=" * 52)
    print(f"Indicators Processed   : {actual_count} live IoCs")
    print(f"Total Execution Time   : {total_time_ms:.2f} ms")
    print(f"Avg Latency / Indicator: {avg_latency_ms:.4f} ms")
    print(f"Throughput             : {(actual_count / (total_time_ms / 1000)):.0f} indicators/sec")
    print(f"PII Redaction Accuracy : {redaction_accuracy:.2f}% ({leaks} leaks detected)")
    print("=" * 52)

if __name__ == "__main__":
    run_benchmark(sample_size=100)