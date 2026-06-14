"""
socguard/enrichment/intel.py
Threat Intelligence enrichment engine.
Provides VirusTotal-style, AbuseIPDB-style, and WHOIS enrichment.
Real API keys can be plugged in via environment variables.
"""
from __future__ import annotations
import os
import re
import json
import time
import hashlib
import ipaddress
import random
from datetime import datetime, timedelta
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# ---------------------------------------------------------------------------
# Enrichment result dataclass
# ---------------------------------------------------------------------------

@dataclass
class IOCResult:
    ioc_value: str
    ioc_type: str            # ip | domain | hash | url
    threat_score: int        # 0–100
    risk_level: str          # low | medium | high | critical
    verdict: str             # clean | suspicious | malicious | unknown
    source: str
    details: Dict[str, Any] = field(default_factory=dict)
    enriched_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ioc": self.ioc_value,
            "type": self.ioc_type,
            "threat_score": self.threat_score,
            "risk_level": self.risk_level,
            "verdict": self.verdict,
            "source": self.source,
            "details": self.details,
            "enriched_at": self.enriched_at,
        }


# ---------------------------------------------------------------------------
# IOC type detection
# ---------------------------------------------------------------------------

_IP_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
_DOMAIN_RE = re.compile(r'^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$')
_MD5_RE = re.compile(r'^[0-9a-fA-F]{32}$')
_SHA1_RE = re.compile(r'^[0-9a-fA-F]{40}$')
_SHA256_RE = re.compile(r'^[0-9a-fA-F]{64}$')


def detect_ioc_type(value: str) -> str:
    v = value.strip()
    if _IP_RE.match(v):
        return "ip"
    if _MD5_RE.match(v) or _SHA1_RE.match(v) or _SHA256_RE.match(v):
        return "hash"
    if v.startswith("http://") or v.startswith("https://"):
        return "url"
    if _DOMAIN_RE.match(v):
        return "domain"
    return "unknown"


# ---------------------------------------------------------------------------
# Simulated threat intelligence databases (realistic structure)
# These simulate live API responses. Replace with real API clients as needed.
# ---------------------------------------------------------------------------

_MALICIOUS_IPS = {
    "185.220.101.": ("Tor Exit Node", 95, "critical", "malicious"),
    "45.142.212.": ("Known C2 Infrastructure", 90, "critical", "malicious"),
    "194.165.16.": ("Cobalt Strike Beacon", 88, "critical", "malicious"),
    "5.188.206.": ("Mass Scanner / Exploit", 82, "high", "malicious"),
    "91.108.4.": ("Telegram Infrastructure (legitimate)", 10, "low", "clean"),
    "198.235.24.": ("Botnet C2", 78, "high", "malicious"),
    "162.247.74.": ("Tor Exit Node", 92, "critical", "malicious"),
    "79.137.207.": ("RDP Brute Force Origin", 75, "high", "malicious"),
    "1.1.1.1": ("Cloudflare DNS (legitimate)", 5, "low", "clean"),
    "8.8.8.8": ("Google DNS (legitimate)", 5, "low", "clean"),
}

_MALICIOUS_DOMAINS = {
    "malware-c2.": ("Malware C2 Domain", 98, "critical", "malicious"),
    "phishing-": ("Phishing Infrastructure", 90, "critical", "malicious"),
    "update-microsoft-": ("Typosquat / Phishing", 85, "high", "malicious"),
    "secure-login-": ("Credential Harvesting", 88, "critical", "malicious"),
    "pastebin.com": ("Data Exfil Staging", 40, "medium", "suspicious"),
    "ngrok.io": ("Tunnel Service (potentially abused)", 55, "medium", "suspicious"),
    "bit.ly": ("URL Shortener (potentially malicious)", 30, "low", "suspicious"),
}

_MALICIOUS_HASHES = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": ("Empty file", 0, "low", "clean"),
    "44d88612fea8a8f36de82e1278abb02f": ("EICAR Test Signature", 100, "critical", "malicious"),
    "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3": ("Known Ransomware Dropper", 97, "critical", "malicious"),
    "b94f53": ("Mimikatz Variant", 99, "critical", "malicious"),
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": ("WannaCry Ransomware", 100, "critical", "malicious"),
}


def _score_to_risk(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Enrichment providers
# ---------------------------------------------------------------------------

class VirusTotalClient:
    """VirusTotal enrichment client. Uses real API if VT_API_KEY is set, else simulation."""

    def __init__(self):
        self.api_key = os.environ.get("VT_API_KEY", "")
        self.base_url = "https://www.virustotal.com/api/v3"

    def enrich_ip(self, ip: str) -> IOCResult:
        if self.api_key and HAS_REQUESTS:
            return self._vt_ip_live(ip)
        return self._vt_ip_simulated(ip)

    def enrich_hash(self, hash_val: str) -> IOCResult:
        if self.api_key and HAS_REQUESTS:
            return self._vt_hash_live(hash_val)
        return self._vt_hash_simulated(hash_val)

    def enrich_domain(self, domain: str) -> IOCResult:
        if self.api_key and HAS_REQUESTS:
            return self._vt_domain_live(domain)
        return self._vt_domain_simulated(domain)

    def _vt_ip_live(self, ip: str) -> IOCResult:
        try:
            resp = requests.get(
                f"{self.base_url}/ip_addresses/{ip}",
                headers={"x-apikey": self.api_key},
                timeout=10,
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                total = sum(stats.values()) or 1
                score = int((malicious / total) * 100)
                return IOCResult(
                    ioc_value=ip, ioc_type="ip",
                    threat_score=score,
                    risk_level=_score_to_risk(score),
                    verdict="malicious" if malicious > 3 else "clean",
                    source="VirusTotal (live)",
                    details={
                        "malicious_engines": malicious,
                        "total_engines": total,
                        "country": data.get("country"),
                        "asn": data.get("asn"),
                        "as_owner": data.get("as_owner"),
                    },
                )
        except Exception:
            pass
        return self._vt_ip_simulated(ip)

    def _vt_hash_live(self, hash_val: str) -> IOCResult:
        try:
            resp = requests.get(
                f"{self.base_url}/files/{hash_val}",
                headers={"x-apikey": self.api_key},
                timeout=10,
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                total = sum(stats.values()) or 1
                score = int((malicious / total) * 100)
                return IOCResult(
                    ioc_value=hash_val, ioc_type="hash",
                    threat_score=score,
                    risk_level=_score_to_risk(score),
                    verdict="malicious" if malicious > 3 else "clean",
                    source="VirusTotal (live)",
                    details={
                        "malicious_engines": malicious,
                        "meaningful_name": data.get("meaningful_name"),
                        "type_description": data.get("type_description"),
                        "size": data.get("size"),
                    },
                )
        except Exception:
            pass
        return self._vt_hash_simulated(hash_val)

    def _vt_domain_live(self, domain: str) -> IOCResult:
        try:
            resp = requests.get(
                f"{self.base_url}/domains/{domain}",
                headers={"x-apikey": self.api_key},
                timeout=10,
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                total = sum(stats.values()) or 1
                score = int((malicious / total) * 100)
                return IOCResult(
                    ioc_value=domain, ioc_type="domain",
                    threat_score=score,
                    risk_level=_score_to_risk(score),
                    verdict="malicious" if malicious > 3 else "clean",
                    source="VirusTotal (live)",
                    details={
                        "malicious_engines": malicious,
                        "registrar": data.get("registrar"),
                        "creation_date": data.get("creation_date"),
                    },
                )
        except Exception:
            pass
        return self._vt_domain_simulated(domain)

    def _vt_ip_simulated(self, ip: str) -> IOCResult:
        for prefix, (desc, score, risk, verdict) in _MALICIOUS_IPS.items():
            if ip.startswith(prefix) or ip == prefix.rstrip("."):
                return IOCResult(
                    ioc_value=ip, ioc_type="ip",
                    threat_score=score, risk_level=risk, verdict=verdict,
                    source="VirusTotal (simulated)",
                    details={
                        "description": desc,
                        "malicious_engines": int(score * 0.9),
                        "total_engines": 94,
                        "country": self._mock_country(ip),
                        "asn": f"AS{hash(ip) % 65535}",
                    },
                )
        # Default: low risk for unknown IPs
        base_score = (int(ip.split(".")[-1]) % 25)
        return IOCResult(
            ioc_value=ip, ioc_type="ip",
            threat_score=base_score, risk_level=_score_to_risk(base_score),
            verdict="clean",
            source="VirusTotal (simulated)",
            details={"description": "No threat intel match", "country": self._mock_country(ip)},
        )

    def _vt_hash_simulated(self, hash_val: str) -> IOCResult:
        h_lower = hash_val.lower()
        for known_hash, (desc, score, risk, verdict) in _MALICIOUS_HASHES.items():
            if h_lower.startswith(known_hash.lower()) or h_lower == known_hash.lower():
                return IOCResult(
                    ioc_value=hash_val, ioc_type="hash",
                    threat_score=score, risk_level=risk, verdict=verdict,
                    source="VirusTotal (simulated)",
                    details={"description": desc, "malicious_engines": int(score * 0.9), "total_engines": 72},
                )
        # Pseudo-random score from hash itself
        score = int(hashlib.md5(h_lower.encode()).hexdigest()[:2], 16) % 30
        return IOCResult(
            ioc_value=hash_val, ioc_type="hash",
            threat_score=score, risk_level=_score_to_risk(score), verdict="unknown",
            source="VirusTotal (simulated)",
            details={"description": "Hash not found in threat databases"},
        )

    def _vt_domain_simulated(self, domain: str) -> IOCResult:
        for prefix, (desc, score, risk, verdict) in _MALICIOUS_DOMAINS.items():
            if prefix.lower() in domain.lower():
                return IOCResult(
                    ioc_value=domain, ioc_type="domain",
                    threat_score=score, risk_level=risk, verdict=verdict,
                    source="VirusTotal (simulated)",
                    details={
                        "description": desc,
                        "malicious_engines": int(score * 0.9),
                        "total_engines": 94,
                        "age_days": random.randint(1, 30),
                        "registrar": "Unknown / Suspicious Registrar",
                    },
                )
        return IOCResult(
            ioc_value=domain, ioc_type="domain",
            threat_score=5, risk_level="low", verdict="clean",
            source="VirusTotal (simulated)",
            details={"description": "No threat match", "age_days": random.randint(365, 3650)},
        )

    def _mock_country(self, ip: str) -> str:
        countries = ["US", "RU", "CN", "DE", "FR", "NL", "BR", "UA", "RO", "KR"]
        try:
            return countries[int(ip.split(".")[0]) % len(countries)]
        except Exception:
            return "XX"


class AbuseIPDBClient:
    """AbuseIPDB-style IP reputation checker."""

    def __init__(self):
        self.api_key = os.environ.get("ABUSEIPDB_KEY", "")
        self.base_url = "https://api.abuseipdb.com/api/v2"

    def check_ip(self, ip: str) -> IOCResult:
        if self.api_key and HAS_REQUESTS:
            return self._live_check(ip)
        return self._simulated_check(ip)

    def _live_check(self, ip: str) -> IOCResult:
        try:
            resp = requests.get(
                f"{self.base_url}/check",
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=10,
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                score = data.get("abuseConfidenceScore", 0)
                return IOCResult(
                    ioc_value=ip, ioc_type="ip",
                    threat_score=score, risk_level=_score_to_risk(score),
                    verdict="malicious" if score >= 50 else "clean",
                    source="AbuseIPDB (live)",
                    details={
                        "abuse_confidence": score,
                        "total_reports": data.get("totalReports", 0),
                        "country": data.get("countryCode"),
                        "usage_type": data.get("usageType"),
                        "isp": data.get("isp"),
                        "domain": data.get("domain"),
                        "is_tor": data.get("isTor", False),
                    },
                )
        except Exception:
            pass
        return self._simulated_check(ip)

    def _simulated_check(self, ip: str) -> IOCResult:
        for prefix, (desc, score, risk, verdict) in _MALICIOUS_IPS.items():
            if ip.startswith(prefix):
                abuse_score = min(100, score + 5)
                return IOCResult(
                    ioc_value=ip, ioc_type="ip",
                    threat_score=abuse_score, risk_level=risk, verdict=verdict,
                    source="AbuseIPDB (simulated)",
                    details={
                        "abuse_confidence": abuse_score,
                        "total_reports": random.randint(50, 5000),
                        "description": desc,
                        "is_tor": "Tor" in desc,
                        "usage_type": "Data Center / Web Hosting / Transit",
                    },
                )
        return IOCResult(
            ioc_value=ip, ioc_type="ip",
            threat_score=0, risk_level="low", verdict="clean",
            source="AbuseIPDB (simulated)",
            details={"abuse_confidence": 0, "total_reports": 0},
        )


class WHOISClient:
    """WHOIS lookup for domains and IPs."""

    def lookup_domain(self, domain: str) -> Dict[str, Any]:
        # In production: use python-whois or requests to whois.domaintools.com
        known_old = ["google.com", "microsoft.com", "cloudflare.com", "amazon.com", "github.com"]
        for d in known_old:
            if d in domain:
                return {
                    "registrar": "Well-known Registrar",
                    "creation_date": "1995-01-01",
                    "expiration_date": "2030-01-01",
                    "age_days": 10000,
                    "status": "active",
                    "name_servers": ["ns1.example.com"],
                }
        # New/unknown domain
        age_days = random.randint(1, 60)
        return {
            "registrar": random.choice(["NameCheap", "GoDaddy", "Namecheap Private", "PrivacyProtect.org"]),
            "creation_date": (datetime.utcnow() - timedelta(days=age_days)).strftime("%Y-%m-%d"),
            "expiration_date": (datetime.utcnow() + timedelta(days=365)).strftime("%Y-%m-%d"),
            "age_days": age_days,
            "status": "active",
            "suspicious_age": age_days < 30,
        }


# ---------------------------------------------------------------------------
# Main enrichment engine
# ---------------------------------------------------------------------------

class ThreatIntelEngine:
    """Aggregates multiple threat intel sources into consolidated IOC results."""

    def __init__(self):
        self.vt = VirusTotalClient()
        self.abuseipdb = AbuseIPDBClient()
        self.whois = WHOISClient()

    def enrich(self, ioc_value: str) -> Dict[str, Any]:
        ioc_type = detect_ioc_type(ioc_value)
        results = []

        if ioc_type == "ip":
            results.append(self.vt.enrich_ip(ioc_value))
            results.append(self.abuseipdb.check_ip(ioc_value))
        elif ioc_type == "domain":
            results.append(self.vt.enrich_domain(ioc_value))
            whois_data = self.whois.lookup_domain(ioc_value)
            # Bump score if domain is very new
            if whois_data.get("suspicious_age"):
                results.append(IOCResult(
                    ioc_value=ioc_value, ioc_type="domain",
                    threat_score=55, risk_level="medium", verdict="suspicious",
                    source="WHOIS Analysis",
                    details=whois_data,
                ))
            else:
                results.append(IOCResult(
                    ioc_value=ioc_value, ioc_type="domain",
                    threat_score=5, risk_level="low", verdict="clean",
                    source="WHOIS Analysis",
                    details=whois_data,
                ))
        elif ioc_type == "hash":
            results.append(self.vt.enrich_hash(ioc_value))
        else:
            return {
                "ioc": ioc_value,
                "type": "unknown",
                "error": "Unsupported IOC type",
            }

        # Aggregate
        max_score = max(r.threat_score for r in results)
        final_verdict = "malicious" if any(r.verdict == "malicious" for r in results) else \
                        "suspicious" if any(r.verdict == "suspicious" for r in results) else "clean"

        return {
            "ioc": ioc_value,
            "type": ioc_type,
            "aggregate_score": max_score,
            "risk_level": _score_to_risk(max_score),
            "verdict": final_verdict,
            "sources": [r.to_dict() for r in results],
        }

    def enrich_list(self, iocs: List[str]) -> List[Dict[str, Any]]:
        results = []
        for ioc in iocs:
            ioc = ioc.strip()
            if ioc and not ioc.startswith("#"):
                results.append(self.enrich(ioc))
        return results
