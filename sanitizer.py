import re
import hashlib
import json
from datetime import datetime, timezone
from stix2 import Identity, Indicator, Bundle, TLP_AMBER, TLP_GREEN

class CTISanitizer:
    def __init__(self, agency_name: str, salt: str = "agency_secret_salt"):
        self.salt = salt
        # Create a standardized STIX Identity for the sharing agency
        self.agency_identity = Identity(
            name=agency_name,
            identity_class="organization",
            sectors=["government-national-security"]
        )

    def pseudonymize_case_id(self, raw_id: str) -> str:
        """Hashes sensitive internal case/officer IDs so partners can correlate without seeing raw IDs."""
        hashed = hashlib.sha256(f"{self.salt}:{raw_id}".encode()).hexdigest()[:12]
        return f"CASE-ANON-{hashed.upper()}"

    def redact_pii_and_sources(self, text: str) -> str:
        """Removes internal informant tags, officer emails, and internal subnet IPs."""
        # Redact email addresses
        text = re.sub(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', '[REDACTED_EMAIL]', text)
        # Redact internal private IP ranges (e.g., 10.x.x.x or 192.168.x.x)
        text = re.sub(r'\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b', '[INTERNAL_SENSOR_IP]', text)
        # Redact bracketed operational source tags like [SOURCE: ...]
        text = re.sub(r'\[SOURCE:.*?\]', '[REDACTED_OPERATIONAL_SOURCE]', text)
        return text

    def process_raw_alert(self, raw_alert: dict) -> Indicator:
        """Converts a raw internal alert into a sanitized STIX 2.1 Indicator."""
        anon_case = self.pseudonymize_case_id(raw_alert["internal_case_id"])
        clean_description = self.redact_pii_and_sources(raw_alert["analyst_notes"])
        
        # Build valid STIX pattern (e.g., for malicious IPv4 or domain)
        ioc_type = raw_alert["ioc_type"]
        ioc_value = raw_alert["ioc_value"]
        stix_pattern = f"[{ioc_type}:value = '{ioc_value}']"

        # Downgrade Traffic Light Protocol (TLP) from AMBER to GREEN after sanitization
        indicator = Indicator(
            name=f"Sanitized Threat Indicator ({anon_case})",
            description=clean_description,
            pattern=stix_pattern,
            pattern_type="stix",
            valid_from=datetime.now(timezone.utc),
            created_by_ref=self.agency_identity.id,
            object_marking_refs=[TLP_GREEN.id],
            labels=["malicious-activity", "sanitized-cti"]
        )
        return indicator

    def export_bundle(self, raw_alerts: list, output_file: str = "sanitized_bundle.json"):
        """Packages sanitized indicators into a valid STIX 2.1 Bundle."""
        stix_objects = [self.agency_identity, TLP_GREEN]
        for alert in raw_alerts:
            stix_objects.append(self.process_raw_alert(alert))

        bundle = Bundle(objects=stix_objects)
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(bundle.serialize(pretty=True))
        print(f"[+] Exported {len(raw_alerts)} sanitized STIX 2.1 indicators to {output_file}")


if __name__ == "__main__":
    # Simulated raw intelligence feed from a national enforcement unit
    sample_raw_alerts = [
        {
            "internal_case_id": "NDLEA-CYBER-2026-089",
            "ioc_type": "ipv4-addr",
            "ioc_value": "185.220.101.45",
            "analyst_notes": (
                "C2 server linked to darknet trafficking portal. Detected by internal sensor 10.24.12.8. "
                "[SOURCE: Informant Alpha-7] Contact lead officer insp.musa@agency.gov.ng for warrant details."
            )
        },
        {
            "internal_case_id": "NDLEA-CYBER-2026-092",
            "ioc_type": "domain-name",
            "ioc_value": "secure-drop-logistics-node.xyz",
            "analyst_notes": (
                "Phishing and encrypted courier coordination domain observed from 192.168.1.44. "
                "[SOURCE: Joint Border Taskforce Wiretap]"
            )
        }
    ]

    sanitizer = CTISanitizer(agency_name="National Law Enforcement Cyber Unit")
    sanitizer.export_bundle(sample_raw_alerts)