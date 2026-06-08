"""
Advanced OSINT Tool — multi-source reconnaissance with parallel search.

Environment variables (all optional):
    SHODAN_API_KEY   — Shodan host/port intelligence

Use only for lawful, authorized research.
"""

from __future__ import annotations

import json
import logging
import mimetypes
import os
import random
import re
import socket
import tempfile
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable
from urllib.parse import quote, parse_qs, urlparse

import requests
from bs4 import BeautifulSoup

# Settings file to persist API keys and other user preferences
SETTINGS_FILE = "osint_settings.json"


def load_settings() -> dict[str, Any]:
    try:
        if os.path.isfile(SETTINGS_FILE):
            with open(SETTINGS_FILE, "r", encoding="utf-8") as fh:
                return json.load(fh)
    except Exception:
        logging.exception("Failed to load settings")
    return {}


def save_settings(settings: dict[str, Any]) -> None:
    try:
        with open(SETTINGS_FILE, "w", encoding="utf-8") as fh:
            json.dump(settings, fh, indent=2)
    except Exception:
        logging.exception("Failed to save settings")

try:
    import shodan

    SHODAN_AVAILABLE = True
except ImportError:
    shodan = None
    SHODAN_AVAILABLE = False

try:
    import dns.resolver

    DNS_AVAILABLE = True
except ImportError:
    dns = None
    DNS_AVAILABLE = False

try:
    import whois

    WHOIS_AVAILABLE = True
except ImportError:
    whois = None
    WHOIS_AVAILABLE = False

try:
    from googlesearch import search as google_search

    GOOGLESEARCH_AVAILABLE = True
except ImportError:
    google_search = None
    GOOGLESEARCH_AVAILABLE = False

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler("osint.log"),
        logging.StreamHandler(),
    ],
)

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edg/125.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
]

QUERY_TEMPLATES: dict[str, list[str]] = {
    "Username": [
        '"{value}" (site:github.com OR site:gitlab.com OR site:reddit.com OR site:twitter.com OR site:x.com)',
        '"{value}" (site:instagram.com OR site:tiktok.com OR site:linkedin.com OR site:pinterest.com)',
        '"{value}" (site:medium.com OR site:dev.to OR site:keybase.io OR site:hackerone.com)',
    ],
    "Email": [
        '"{value}"',
        '"{value}" (password OR leak OR breach OR dump OR pastebin)',
        '"{value}" site:github.com OR site:gitlab.com',
    ],
    "Phone": [
        '"{value}"',
        '"{value}" (contact OR phone OR whatsapp OR telegram)',
    ],
    "IP": ['"{value}"', "ip:{value}"],
    "MAC": ['"{value}"', '"{value}" vendor OR manufacturer'],
    "Domain": [
        "site:{value}",
        '"{value}" (whois OR dns OR subdomain OR certificate)',
    ],
    "Location": [
        '"{value}" (coordinates OR map OR address OR geolocation)',
        '"{value}" site:openstreetmap.org OR site:google.com/maps',
    ],
}

GOOGLE_DORKS: dict[str, list[str]] = {
    "Username": [
        '"{value}" (site:github.com OR site:gitlab.com OR site:reddit.com OR site:x.com OR site:instagram.com OR site:linkedin.com)',
        '"{value}" (intitle:profile OR intitle:about OR intitle:contact)',
        '"{value}" (site:pastebin.com OR site:ghostbin.com OR site:github.com) (password OR leak OR dump)',
    ],
    "Email": [
        '"{value}" (password OR breach OR leak OR dump OR pastebin OR "haveibeenpwned")',
        '"{value}" site:github.com OR site:gitlab.com OR site:pastebin.com OR site:reddit.com',
        '"{value}" (intext:@ OR inurl:email OR inurl:contact)',
    ],
    "Phone": [
        '"{value}" (contact OR phone OR cell OR mobile OR whatsapp OR telegram OR signal)',
        '"{value}" (site:linkedin.com OR site:facebook.com OR site:twitter.com OR site:instagram.com)',
        '"{value}" (breach OR dump OR leak OR pastebin OR "data breach")',
        'reverse phone OR "reverse lookup" "{value}"',
        'site:truecaller.com "{value}"',
        '"{value}" (business OR contact OR customer OR support)',
    ],
    "IP": [
        '"{value}"',
        'ip:{value}',
        '"{value}" (site:censys.io OR site:shodan.io OR site:virustotal.com)',
    ],
    "MAC": [
        '"{value}" (vendor OR manufacturer OR OUI OR "MAC address")',
        '"{value}" (site:github.com OR site:pastebin.com OR site:reddit.com)',
    ],
    "Domain": [
        'site:{value}',
        '"{value}" (intitle:"index of" OR inurl:"/wp-content/uploads/" OR inurl:"/upload/")',
        '"{value}" (whois OR dns OR subdomain OR ssl OR certificate)',
        '"{value}" (site:pastebin.com OR site:github.com OR site:twitter.com)',
    ],
    "Location": [
        '"{value}" (coordinates OR map OR address OR geolocation OR "OpenStreetMap")',
        '"{value}" site:google.com/maps OR site:openstreetmap.org OR site:bing.com/maps',
    ],
}

INPUT_PLACEHOLDERS = {
    "Username": "Enter username",
    "Email": "Enter email address",
    "Phone": "Enter phone number",
    "IP": "Enter IP address",
    "MAC": "Enter MAC address",
    "Domain": "Enter domain (example.com)",
    "Location": "Enter location name",
    "Image": "Select an image file",
}

VALIDATORS = {
    "Email": re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$"),
    "IP": re.compile(
        r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$"
    ),
    "MAC": re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$"),
    "Domain": re.compile(
        r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    ),
    "Phone": re.compile(r"^\+?[\d\s().-]{7,}$"),
}

USERNAME_SITES: list[tuple[str, str]] = [
    ("GitHub", "https://github.com/{value}"),
    ("GitLab", "https://gitlab.com/{value}"),
    ("Reddit", "https://www.reddit.com/user/{value}"),
    ("Twitter/X", "https://x.com/{value}"),
    ("Instagram", "https://www.instagram.com/{value}/"),
    ("TikTok", "https://www.tiktok.com/@{value}"),
    ("Pinterest", "https://www.pinterest.com/{value}/"),
    ("Medium", "https://medium.com/@{value}"),
    ("Dev.to", "https://dev.to/{value}"),
    ("Keybase", "https://keybase.io/{value}"),
    ("Hacker News", "https://news.ycombinator.com/user?id={value}"),
    ("Steam", "https://steamcommunity.com/id/{value}"),
]

SEARCH_ENGINES = {
    "Google": "https://www.google.com/search?q={query}&num=10",
    "DuckDuckGo": "https://html.duckduckgo.com/html/?q={query}",
    "Yandex": "https://yandex.com/search/?text={query}",
    "Bing": "https://www.bing.com/search?q={query}",
}

DARK_WEB_DORKS: dict[str, list[str]] = {
    "Username": [
        '"{value}" account OR profile OR user',
        'buy "{value}" OR sell "{value}"',
        '"{value}" forum OR marketplace',
    ],
    "Email": [
        '"{value}" breach OR dump OR leak',
        '"{value}" password OR credentials OR account',
        'site:paste* "{value}" OR site:breach* "{value}"',
    ],
    "Phone": [
        '"{value}" breach OR dump OR leak OR seller',
        '"{value}" (site:paste* OR site:breach*)',
        'buy sell "{value}" OR contact "{value}"',
    ],
    "IP": [
        '"{value}" botnet OR malware OR infected',
        '"{value}" proxy OR vpn OR hosting',
        '"{value}" database OR server',
    ],
    "Domain": [
        'site:{value} OR "{value}" marketplace',
        '"{value}" admin OR login OR panel',
        '"{value}" exploit OR vulnerability OR database',
    ],
}


@dataclass
class SearchResult:
    title: str
    url: str
    description: str = ""
    source: str = ""
    category: str = "web"

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class ScanReport:
    target_type: str
    target_value: str
    started_at: str
    finished_at: str = ""
    results: list[SearchResult] = field(default_factory=list)
    enrichment: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_type": self.target_type,
            "target_value": self.target_value,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "results": [r.to_dict() for r in self.results],
            "enrichment": self.enrichment,
        }


class RateLimiter:
    def __init__(self, max_requests: int = 25, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._history: list[float] = []
        self._host_history: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def acquire(self, host: str | None = None) -> None:
        """Acquire with optional per-host rate limiting."""
        with self._lock:
            while True:
                now = time.time()
                self._history = [t for t in self._history if now - t < self.window_seconds]
                if len(self._history) < self.max_requests:
                    self._history.append(time.time())
                    # add per-host delay if specified
                    if host:
                        if host not in self._host_history:
                            self._host_history[host] = []
                        self._host_history[host] = [t for t in self._host_history.get(host, []) if now - t < 2]
                        self._host_history[host].append(time.time())
                    return
                sleep_for = self.window_seconds - (now - self._history[0]) + random.uniform(0.2, 0.8)
                logging.info("Rate limit reached, sleeping %.1fs", sleep_for)
                time.sleep(max(sleep_for, 0.5))


def _default_headers() -> dict[str, str]:
    """Generate randomized headers to avoid detection."""
    return {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8",
        "Accept-Language": random.choice([
            "en-US,en;q=0.9",
            "en-GB,en;q=0.8",
            "en;q=0.7",
            "en-US,en;q=0.5",
        ]),
        "Accept-Encoding": "gzip, deflate, br",
        "DNT": "1",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Cache-Control": "max-age=0",
    }


def _request_with_retry(
    session: requests.Session,
    method: str,
    url: str,
    max_retries: int = 3,
    backoff_factor: float = 1.5,
    **kwargs: Any,
) -> requests.Response | None:
    """Execute HTTP request with exponential backoff for 429/403 errors."""
    for attempt in range(max_retries):
        try:
            # Add random delay before request
            time.sleep(random.uniform(0.5, 2.5))
            
            response = session.request(method, url, **kwargs)
            
            # Handle rate limiting (429) and forbidden (403)
            if response.status_code == 429:
                wait_time = int(response.headers.get("Retry-After", 2 ** attempt * backoff_factor))
                logging.warning(f"Rate limited (429) on {url}, waiting {wait_time}s")
                time.sleep(wait_time)
                continue
            elif response.status_code == 403:
                # Likely blocked; retry with longer delay
                wait_time = 2 ** attempt * backoff_factor
                if attempt < max_retries - 1:
                    logging.warning(f"Forbidden (403) on {url}, retrying in {wait_time}s")
                    time.sleep(wait_time)
                    continue
            
            return response
        except requests.RequestException as exc:
            if attempt < max_retries - 1:
                wait_time = 2 ** attempt * backoff_factor
                logging.warning(f"Request failed ({exc}), retrying in {wait_time}s")
                time.sleep(wait_time)
            else:
                logging.error(f"Request failed after {max_retries} attempts: {exc}")
                return None
    
    return None


def normalize_domain(value: str) -> str:
    value = value.strip().lower()
    value = re.sub(r"^https?://", "", value)
    return value.split("/")[0].split("?")[0].strip()


def dedupe_results(results: list[SearchResult]) -> list[SearchResult]:
    seen: set[str] = set()
    unique: list[SearchResult] = []
    for item in results:
        key = item.url.rstrip("/").lower() if item.url else item.title.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


class OSINTEnrichment:
    """Direct API / protocol lookups — faster and more reliable than scraping."""

    def __init__(self, session: requests.Session, limiter: RateLimiter, settings: dict[str, Any] | None = None):
        self.session = session
        self.limiter = limiter
        # settings parameter kept for future use (IntelX removed)

    def run(self, target_type: str, value: str, cancel_event: threading.Event) -> list[dict[str, Any]]:
        runners: dict[str, Callable[[str, threading.Event], list[dict[str, Any]]]] = {
            "Username": self.username_presence,
            "Email": self.email_intel,
            "IP": self.ip_intel,
            "Domain": self.domain_recon,
            "MAC": self.mac_vendor,
            "Location": self.geocode,
            "Phone": self.phone_format,
        }
        runner = runners.get(target_type)
        if not runner or cancel_event.is_set():
            return []
        return runner(value, cancel_event)

    def username_presence(self, username: str, cancel_event: threading.Event) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []

        def probe(site: tuple[str, str]) -> dict[str, Any] | None:
            if cancel_event.is_set():
                return None
            name, template = site
            url = template.format(value=username)
            try:
                self.limiter.acquire()
                resp = self.session.head(url, allow_redirects=True, timeout=8)
                if resp.status_code == 200:
                    return {"module": "Username Probe", "site": name, "status": "found", "url": url}
                if resp.status_code == 404:
                    return {"module": "Username Probe", "site": name, "status": "not_found", "url": url}
                return {"module": "Username Probe", "site": name, "status": f"http_{resp.status_code}", "url": url}
            except requests.RequestException as exc:
                return {"module": "Username Probe", "site": name, "status": "error", "detail": str(exc)}

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(probe, site) for site in USERNAME_SITES]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    findings.append(result)

        found = [f for f in findings if f.get("status") == "found"]
        logging.info("Username probe: %d/%d profiles found", len(found), len(USERNAME_SITES))
        return findings

    def email_intel(self, email: str, cancel_event: threading.Event) -> list[dict[str, Any]]:
        if cancel_event.is_set():
            return []

        findings: list[dict[str, Any]] = []
        local, _, domain = email.partition("@")
        findings.append({"module": "Email Parse", "local": local, "domain": domain})

        if domain and DNS_AVAILABLE:
            try:
                mx = dns.resolver.resolve(domain, "MX", lifetime=5)
                findings.append({"module": "Email Domain MX", "records": [str(r) for r in mx]})
            except Exception as exc:
                findings.append({"module": "Email Domain MX", "error": str(exc)})

        if domain:
            findings.append({"module": "Email Domain Recon", "domain": domain})
            findings.extend(self.domain_recon(domain, cancel_event))

        return findings

    def ip_intel(self, ip: str, cancel_event: threading.Event) -> list[dict[str, Any]]:
        if cancel_event.is_set():
            return []

        findings: list[dict[str, Any]] = []

        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            findings.append({"module": "Reverse DNS", "hostname": hostname})
            if hostname and "." in hostname:
                findings.append({"module": "Reverse DNS Domain", "hostname": hostname})
                findings.extend(self.domain_recon(hostname, cancel_event))
        except OSError:
            findings.append({"module": "Reverse DNS", "hostname": None})

        try:
            self.limiter.acquire()
            resp = self.session.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,message,country,regionName,city,lat,lon,isp,org,as,reverse,query"},
                timeout=10,
            )
            data = resp.json()
            if data.get("status") == "success":
                findings.append({"module": "IP Geolocation", **data})
            else:
                findings.append({"module": "IP Geolocation", "error": data.get("message", "lookup failed")})
        except (requests.RequestException, ValueError) as exc:
            findings.append({"module": "IP Geolocation", "error": str(exc)})

        return findings

    def domain_recon(self, domain: str, cancel_event: threading.Event) -> list[dict[str, Any]]:
        if cancel_event.is_set():
            return []

        domain = normalize_domain(domain)
        findings: list[dict[str, Any]] = [{"module": "Domain Normalize", "domain": domain}]

        if DNS_AVAILABLE:
            for record_type in ("A", "AAAA", "MX", "NS", "TXT"):
                if cancel_event.is_set():
                    break
                try:
                    answers = dns.resolver.resolve(domain, record_type, lifetime=5)
                    values = [str(r) for r in answers]
                    findings.append({"module": "DNS", "type": record_type, "records": values})
                except Exception as exc:
                    findings.append({"module": "DNS", "type": record_type, "error": str(exc)})
        else:
            try:
                ip = socket.gethostbyname(domain)
                findings.append({"module": "DNS", "type": "A", "records": [ip]})
            except OSError as exc:
                findings.append({"module": "DNS", "type": "A", "error": str(exc)})

        if WHOIS_AVAILABLE:
            try:
                record = whois.whois(domain)
                findings.append(
                    {
                        "module": "WHOIS",
                        "registrar": record.registrar,
                        "creation_date": str(record.creation_date),
                        "expiration_date": str(record.expiration_date),
                        "name_servers": record.name_servers,
                        "emails": record.emails,
                    }
                )
            except Exception as exc:
                findings.append({"module": "WHOIS", "error": str(exc)})

        try:
            self.limiter.acquire()
            resp = self.session.get(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
                timeout=20,
            )
            if resp.ok:
                certs = resp.json()
                names = sorted({entry.get("name_value", "") for entry in certs if entry.get("name_value")})
                subdomains = [n for n in names if domain in n.lower()][:50]
                findings.append({"module": "crt.sh", "subdomain_count": len(subdomains), "subdomains": subdomains})
        except (requests.RequestException, ValueError) as exc:
            findings.append({"module": "crt.sh", "error": str(exc)})

        return findings

    def mac_vendor(self, mac: str, cancel_event: threading.Event) -> list[dict[str, Any]]:
        if cancel_event.is_set():
            return []

        oui = mac.replace("-", ":").upper()
        try:
            self.limiter.acquire()
            resp = self.session.get(f"https://api.macvendors.com/{quote(oui)}", timeout=10)
            if resp.ok:
                return [{"module": "MAC Vendor", "vendor": resp.text.strip()}]
            return [{"module": "MAC Vendor", "error": f"HTTP {resp.status_code}"}]
        except requests.RequestException as exc:
            return [{"module": "MAC Vendor", "error": str(exc)}]

    def geocode(self, location: str, cancel_event: threading.Event) -> list[dict[str, Any]]:
        if cancel_event.is_set():
            return []

        try:
            self.limiter.acquire()
            resp = self.session.get(
                "https://nominatim.openstreetmap.org/search",
                params={"q": location, "format": "json", "limit": 5},
                headers={"User-Agent": "Advanced-OSINT-Tool/1.0"},
                timeout=12,
            )
            resp.raise_for_status()
            places = resp.json()
            return [{"module": "Geocoding", "results": places}]
        except (requests.RequestException, ValueError) as exc:
            return [{"module": "Geocoding", "error": str(exc)}]

    def phone_format(self, phone: str, cancel_event: threading.Event) -> list[dict[str, Any]]:
        if cancel_event.is_set():
            return []

        digits = re.sub(r"\D", "", phone)
        findings: list[dict[str, Any]] = []

        # basic e164 parsing
        e164 = f"+{digits}" if not phone.startswith("+") else phone
        country_code, area_code, subscriber = self._parse_phone_number(digits)

        findings.append({
            "module": "Phone Parse",
            "raw": phone,
            "digits_only": digits,
            "e164_format": e164,
            "country_code": country_code or "Unknown",
            "area_code": area_code or "Unknown",
        })

        # identify carrier and phone type
        if area_code:
            carrier_info = self._identify_carrier(digits)
            if carrier_info:
                findings.append(carrier_info)

        # attempt free reverse lookup via numverify or similar
        if len(digits) == 10 or len(digits) == 11:
            lookup = self._phone_reverse_lookup(e164, cancel_event)
            if lookup:
                findings.extend(lookup)

        # social media and data broker search queries
        findings.append({
            "module": "Phone Search Dorks",
            "queries": [
                f'"{phone}" OR "{digits}"',
                f'"{area_code}-*" OR "{subscriber}"',
                f'site:linkedin.com "{phone}"',
                f'site:facebook.com "{phone}"',
                f'site:twitter.com "{phone}"',
                f'site:truecaller.com "{phone}" OR "{digits}"',
                f'"{phone}" (breach OR dump OR leak OR pastebin)',
            ],
        })

        return findings

    def _parse_phone_number(self, digits: str) -> tuple[str | None, str | None, str | None]:
        """Parse phone number into country, area, and subscriber components."""
        if len(digits) < 7:
            return None, None, None

        # US/Canada: +1 NPA-NXX-XXXX
        if len(digits) in {10, 11}:
            if len(digits) == 11 and digits.startswith("1"):
                area_code = digits[1:4]
                subscriber = digits[4:]
                return "1 (US/Canada)", area_code, subscriber
            elif len(digits) == 10:
                area_code = digits[:3]
                subscriber = digits[3:]
                return "1 (US/Canada)", area_code, subscriber

        # International: +CC + local number
        if digits.startswith("1") and len(digits) > 10:
            return "1 (US/Canada)", digits[1:4], digits[4:]
        if len(digits) >= 11:
            # Guess country code (1-3 digits)
            cc = digits[:3]
            if len(cc) <= 3:
                return cc, None, digits[len(cc):]

        return None, digits[:3], digits[3:]

    def _identify_carrier(self, digits: str) -> dict[str, Any] | None:
        """Identify carrier and phone type from number pattern."""
        # Common US/Canada carrier prefixes (NPA-NXX ranges)
        carriers = {
            # Verizon
            "201": "Verizon", "202": "Verizon", "203": "Verizon", "205": "Verizon",
            # AT&T
            "206": "AT&T", "207": "AT&T", "208": "AT&T", "209": "AT&T",
            # T-Mobile (Sprint merged)
            "210": "T-Mobile", "212": "T-Mobile", "213": "T-Mobile",
            # Regional carriers
            "410": "Verizon", "412": "Verizon", "415": "AT&T",
            # VoIP indicators
            "999": "Likely VoIP", "555": "Non-geographic (Testing/Media)",
        }

        area_code = digits[:3] if len(digits) >= 3 else None
        exchange_code = digits[3:6] if len(digits) >= 6 else None

        carrier = carriers.get(area_code, carriers.get(exchange_code))

        if carrier:
            phone_type = "Mobile" if area_code not in {"555", "999"} else "Non-geographic"
            return {
                "module": "Phone Carrier",
                "area_code": area_code,
                "carrier": carrier,
                "phone_type": phone_type,
            }
        return None

    def _phone_reverse_lookup(self, e164: str, cancel_event: threading.Event) -> list[dict[str, Any]]:
        """Attempt free reverse phone lookup via public API."""
        if cancel_event.is_set():
            return []

        results: list[dict[str, Any]] = []

        # Try numverify.com free tier (limited requests)
        try:
            self.limiter.acquire()
            # Note: numverify requires API key; this is a fallback attempt
            resp = self.session.get(
                "https://apilayer.net/api/validate",
                params={"number": e164, "country": "US"},
                timeout=8,
            )
            if resp.ok:
                data = resp.json()
                results.append({
                    "module": "Phone Lookup (numverify)",
                    "valid": data.get("valid"),
                    "type": data.get("line_type"),
                    "country": data.get("country_name"),
                })
        except requests.RequestException:
            pass

        # Try OpenCellID API for carrier/tower info (if available)
        try:
            self.limiter.acquire()
            resp = self.session.get(
                "https://www.opencellid.org/api/",
                params={"action": "getCellInfo", "phonenumber": e164, "format": "json"},
                timeout=8,
            )
            if resp.ok:
                data = resp.json()
                if data.get("status") == 200:
                    results.append({
                        "module": "Phone Geo (OpenCellID)",
                        "operator": data.get("operator"),
                        "country": data.get("country_name"),
                    })
        except requests.RequestException:
            pass

        return results



class OSINTSearcher:
    def __init__(self, max_requests_per_minute: int = 12, settings: dict[str, Any] | None = None):
        self.settings = settings or {}
        self.limiter = RateLimiter(max_requests=max_requests_per_minute)
        self.session = requests.Session()
        self.tor_session = None
        # instantiate enrichment with settings
        self.enrichment = OSINTEnrichment(self.session, self.limiter, settings=self.settings)

        api_key = (self.settings.get("SHODAN_API_KEY") if self.settings else None) or os.environ.get(
            "SHODAN_API_KEY", ""
        ).strip()
        self.shodan_api = shodan.Shodan(api_key) if (SHODAN_AVAILABLE and api_key) else None

        # initialize Tor session if enabled in settings
        if self.settings.get("USE_TOR") and self.settings.get("TOR_PROXY_URL"):
            self._init_tor_session()
        # track engine failures to avoid repeatedly querying blocked/unavailable engines
        from collections import defaultdict
        self.engine_failures: dict[str, int] = defaultdict(int)
        self.engine_disabled_until: dict[str, float] = {}
        self._engine_lock = threading.Lock()
        self.auto_disable = bool(self.settings.get("AUTO_DISABLE_ENGINES", True))
        self.safe_mode = False

    def _init_tor_session(self) -> None:
        """Initialize a requests session via SOCKS5 Tor proxy."""
        try:
            proxy_url = self.settings.get("TOR_PROXY_URL", "socks5://127.0.0.1:9050")
            proxies = {"http": proxy_url, "https": proxy_url}
            self.tor_session = requests.Session()
            self.tor_session.proxies.update(proxies)
            self.tor_session.headers.update(_default_headers())
            logging.info(f"Tor session initialized via {proxy_url}")
        except Exception as exc:
            logging.warning(f"Failed to initialize Tor session: {exc}")
            self.tor_session = None

    def get_session_for_engine(self, engine: str) -> requests.Session:
        """Return Tor session for dark-web engines, normal session otherwise."""
        dark_web_engines = {"Ahmia", "Paste Site Archive", "Leaked Databases"}
        if engine in dark_web_engines and self.tor_session:
            return self.tor_session
        return self.session

    def build_queries(self, option: str, value: str | None) -> list[str]:
        if not value:
            return [option]
        templates = QUERY_TEMPLATES.get(option, ['"{value}"'])
        return [template.format(value=value) for template in templates]

    def build_dork_queries(self, option: str, value: str | None) -> list[str]:
        if not value:
            return []
        templates = GOOGLE_DORKS.get(option, [])
        return [template.format(value=value) for template in templates]

    def build_cross_reference_queries(self, values: dict[str, str]) -> list[tuple[str, str]]:
        queries: list[tuple[str, str]] = []
        items = list(values.items())
        for i in range(len(items)):
            type_a, value_a = items[i]
            for type_b, value_b in items[i + 1:]:
                for query in self._cross_queries_for_pair(type_a, value_a, type_b, value_b):
                    if query:
                        queries.append((f"{type_a}↔{type_b}", query))
        return queries

    def _cross_queries_for_pair(self, type_a: str, value_a: str, type_b: str, value_b: str) -> list[str]:
        a = value_a.strip()
        b = value_b.strip()
        if not a or not b or a == b:
            return []

        queries: list[str] = []
        pair = frozenset({type_a, type_b})

        if pair == frozenset({"Email", "Domain"}):
            email = a if type_a == "Email" else b
            domain = normalize_domain(b if type_b == "Domain" else a)
            local = email.split("@", 1)[0]
            queries.extend([
                f'"{email}" site:{domain}',
                f'"@{domain}" "{email}"',
                f'"{local}" site:{domain}',
            ])
        elif pair == frozenset({"Username", "Domain"}):
            username = a if type_a == "Username" else b
            domain = normalize_domain(b if type_b == "Domain" else a)
            queries.extend([
                f'"{username}" site:{domain}',
                f'"{username}@{domain}"',
                f'"{username}" "{domain}"',
            ])
        elif pair == frozenset({"Phone", "Domain"}):
            phone = a if type_a == "Phone" else b
            domain = normalize_domain(b if type_b == "Domain" else a)
            digits = re.sub(r"\D", "", phone)
            queries.extend([
                f'"{phone}" site:{domain}',
                f'"{digits}" site:{domain}',
                f'"{phone}" "{domain}"',
            ])
        elif pair == frozenset({"Domain", "IP"}):
            domain = a if type_a == "Domain" else b
            ip = a if type_a == "IP" else b
            domain = normalize_domain(domain)
            queries.extend([
                f'"{ip}" site:{domain}',
                f'"{domain}" "{ip}"',
                f'ip:{ip} site:{domain}',
            ])
        elif pair == frozenset({"Email", "Username"}):
            email = a if type_a == "Email" else b
            username = a if type_a == "Username" else b
            queries.extend([
                f'"{email}" "{username}"',
                f'"{username}@" "{email.split("@", 1)[-1]}"',
            ])
        elif pair == frozenset({"Email", "Phone"}):
            email = a if type_a == "Email" else b
            phone = a if type_a == "Phone" else b
            queries.extend([
                f'"{email}" "{phone}"',
                f'"{phone}" "{email.split("@", 1)[-1]}"',
            ])
        elif pair == frozenset({"Username", "Phone"}):
            username = a if type_a == "Username" else b
            phone = a if type_a == "Phone" else b
            queries.append(f'"{username}" "{phone}"')
        elif pair == frozenset({"Domain", "Location"}):
            domain = a if type_a == "Domain" else b
            location = a if type_a == "Location" else b
            queries.extend([
                f'"{location}" site:{normalize_domain(domain)}',
                f'"{domain}" "{location}"',
            ])
        else:
            queries.append(f'"{a}" "{b}"')

        return [q for q in queries if q]

    def search_all_engines(
        self,
        queries: list[str],
        engines: list[str],
        cancel_event: threading.Event,
        max_workers: int = 4,
        progress_callback: Callable[[], None] | None = None,
    ) -> list[SearchResult]:
        if cancel_event.is_set():
            return []

        tasks: list[tuple[str, str]] = [(engine, query) for query in queries for engine in engines]
        results: list[SearchResult] = []

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                pool.submit(self.search, query, engine, cancel_event): (engine, query)
                for engine, query in tasks
            }
            for future in as_completed(futures):
                if cancel_event.is_set():
                    break
                engine, query = futures[future]
                try:
                    batch = future.result()
                    results.extend(batch)
                except Exception as exc:
                    logging.error("Engine task failed (%s): %s", engine, exc)
                finally:
                    if progress_callback:
                        progress_callback()

        return dedupe_results(results)

    def search(self, query: str, engine: str, cancel_event: threading.Event | None = None) -> list[SearchResult]:
        if cancel_event and cancel_event.is_set():
            return []

        # skip engine while it's temporarily disabled due to repeated failures
        disabled_until = self.engine_disabled_until.get(engine)
        prefer_tor_fallback = False
        if disabled_until and disabled_until > time.time():
            if self.auto_disable:
                if self.tor_session:
                    logging.info(
                        "Engine %s temporarily disabled until %s, retrying via Tor fallback",
                        engine,
                        time.ctime(disabled_until),
                    )
                    prefer_tor_fallback = True
                else:
                    logging.info("Engine %s temporarily disabled until %s", engine, time.ctime(disabled_until))
                    return []
            else:
                logging.info(
                    "Engine %s still marked disabled until %s, but auto-disable is off; continuing",
                    engine,
                    time.ctime(disabled_until),
                )

        if engine not in SEARCH_ENGINES:
            raise ValueError(f"Unknown engine: {engine}")

        self.limiter.acquire()

        try:
            encoded_query = quote(query, safe="")
            url = SEARCH_ENGINES[engine].format(query=encoded_query)
            session = self.get_session_for_engine(engine, prefer_tor_fallback=prefer_tor_fallback)

            # Use retry logic with anti-detection measures
            response = _request_with_retry(
                session,
                "GET",
                url,
                headers=_default_headers(),
                timeout=18 if self.safe_mode else 15,
                max_retries=2 if self.safe_mode else 3,
                backoff_factor=2.0 if self.safe_mode else 1.5,
            )
            
            if not response:
                logging.warning(f"Failed to fetch {engine} search results after retries")
                # register failure and possibly disable engine
                self._register_engine_failure(engine, "no_response")
                return []

            # if we still receive blocking status codes, mark failure and avoid parsing
            if response.status_code in {403, 429}:
                logging.warning("Engine %s returned status %s, marking failure", engine, response.status_code)
                self._register_engine_failure(engine, f"http_{response.status_code}")
                return []
            
            response.raise_for_status()

            soup = BeautifulSoup(response.text, "html.parser")
            extractors = {
                "Google": self._extract_google_results,
                "DuckDuckGo": self._extract_ddg_results,
                "Yandex": self._extract_yandex_results,
                "Bing": self._extract_bing_results,
                "Ahmia": self._extract_generic_results,
                "Pastebin": self._extract_generic_results,
                "GitHub Code": self._extract_generic_results,
            }
            parsed = extractors.get(engine, self._extract_generic_results)(soup, engine)

            if not parsed and engine == "Google" and GOOGLESEARCH_AVAILABLE:
                parsed = self._google_api_fallback(query, engine)

            # successful fetch — clear any recorded failures for this engine
            self._clear_engine_failures(engine)
            return parsed
        except requests.RequestException as exc:
            logging.error("Network error (%s): %s", engine, exc)
            self._register_engine_failure(engine, str(exc))
            return []

    def _register_engine_failure(self, engine: str, reason: str) -> None:
        """Increment failure count for an engine and temporarily disable it if threshold exceeded."""
        with self._engine_lock:
            self.engine_failures[engine] = self.engine_failures.get(engine, 0) + 1
            count = self.engine_failures[engine]
            backoff = min(60 * (2 ** (count - 1)), 60 * 60)  # exponential up to 1 hour
            disable_until = time.time() + backoff
            self.engine_disabled_until[engine] = disable_until
        logging.warning("Engine %s failure #%d (%s), disabled for %.0fs", engine, count, reason, backoff)

    def _clear_engine_failures(self, engine: str) -> None:
        """Reset failure counters for an engine after a successful request."""
        with self._engine_lock:
            if engine in self.engine_failures:
                del self.engine_failures[engine]
            if engine in self.engine_disabled_until:
                del self.engine_disabled_until[engine]

    def _google_api_fallback(self, query: str, engine: str) -> list[SearchResult]:
        results: list[SearchResult] = []
        try:
            for idx, url in enumerate(google_search(query, num_results=8, sleep_interval=2), start=1):
                results.append(
                    SearchResult(
                        title=f"Google result {idx}",
                        url=url,
                        description="Retrieved via googlesearch-python fallback",
                        source=engine,
                    )
                )
        except Exception as exc:
            logging.warning("Google fallback failed: %s", exc)
        return results

    def search_shodan(self, query: str, cancel_event: threading.Event | None = None) -> list[SearchResult]:
        if cancel_event and cancel_event.is_set():
            return []
        if not self.shodan_api:
            return []

        try:
            data = self.shodan_api.search(query)
            results: list[SearchResult] = []
            for match in data.get("matches", []):
                hostnames = match.get("hostnames") or []
                banner = (match.get("data") or "")[:140]
                ip = match.get("ip_str", "")
                port = match.get("port", "")
                results.append(
                    SearchResult(
                        title=f"{ip}:{port}",
                        url=f"https://www.shodan.io/host/{ip}",
                        description=(
                            f"Host: {hostnames[0] if hostnames else 'N/A'} | "
                            f"Org: {match.get('org', 'Unknown')} | "
                            f"Country: {match.get('location', {}).get('country_name', 'Unknown')} | "
                            f"Banner: {banner}"
                        ),
                        source="Shodan",
                        category="infra",
                    )
                )
            return results
        except Exception as exc:
            logging.error("Shodan error: %s", exc)
            return []

    def _extract_google_results(self, soup: BeautifulSoup, engine: str) -> list[SearchResult]:
        results: list[SearchResult] = []
        selectors = [
            ("div.g", "a", "h3", "div[data-sncf], .VwiC3b, .IsZvec"),
            ("div.Gx5Zad", "a", "h3", ".BNeawe"),
        ]
        for container_sel, link_sel, title_sel, desc_sel in selectors:
            for item in soup.select(container_sel):
                link = item.select_one(link_sel)
                title = item.select_one(title_sel)
                desc = item.select_one(desc_sel)
                if not link or not title:
                    continue
                href = link.get("href", "")
                if href.startswith("/url?q="):
                    href = href.split("/url?q=")[1].split("&")[0]
                results.append(
                    SearchResult(
                        title=title.get_text(strip=True),
                        url=href,
                        description=desc.get_text(strip=True) if desc else "",
                        source=engine,
                    )
                )
            if results:
                break
        return results

    def _extract_ddg_results(self, soup: BeautifulSoup, engine: str) -> list[SearchResult]:
        results: list[SearchResult] = []
        for item in soup.select(".result, .web-result"):
            link = item.select_one("a.result__a, a.result-link")
            title = item.select_one("a.result__a, h2")
            desc = item.select_one(".result__snippet, .result__body")
            if link and title:
                results.append(
                    SearchResult(
                        title=title.get_text(strip=True),
                        url=link.get("href", ""),
                        description=desc.get_text(strip=True) if desc else "",
                        source=engine,
                    )
                )
        return results

    def _extract_yandex_results(self, soup: BeautifulSoup, engine: str) -> list[SearchResult]:
        results: list[SearchResult] = []
        for item in soup.select(".serp-item, .Organic"):
            link = item.select_one("a.link, a.OrganicTitle-Link")
            title = item.select_one("a.link b, h2.OrganicTitle-LinkText")
            desc = item.select_one(".serp-item__text, .OrganicTextContentSpan")
            if link and title:
                results.append(
                    SearchResult(
                        title=title.get_text(strip=True),
                        url=link.get("href", ""),
                        description=desc.get_text(strip=True) if desc else "",
                        source=engine,
                    )
                )
        return results

    def _extract_bing_results(self, soup: BeautifulSoup, engine: str) -> list[SearchResult]:
        results: list[SearchResult] = []
        for item in soup.select(".b_algo"):
            link = item.select_one("a")
            title = item.select_one("h2")
            desc = item.select_one(".b_caption p")
            if link and title:
                results.append(
                    SearchResult(
                        title=title.get_text(strip=True),
                        url=link.get("href", ""),
                        description=desc.get_text(strip=True) if desc else "",
                        source=engine,
                    )
                )
        return results

    def _extract_generic_results(self, soup: BeautifulSoup, engine: str) -> list[SearchResult]:
        results: list[SearchResult] = []
        seen: set[str] = set()
        for link in soup.select("a[href]"):
            href = link.get("href")
            if not href or not href.startswith("http"):
                continue
            if href in seen:
                continue
            seen.add(href)
            title = link.get_text(strip=True) or href
            results.append(
                SearchResult(
                    title=title,
                    url=href,
                    description=f"Generic {engine} match",
                    source=engine,
                )
            )
            if len(results) >= 20:
                break
        return results


class OSINTGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Advanced OSINT Tool")
        self.root.geometry("1000x760")
        self.root.minsize(900, 650)

        self.option_vars: dict[str, tk.BooleanVar] = {}
        self.engine_vars: dict[str, tk.BooleanVar] = {}
        self.input_fields: dict[str, dict] = {}
        self.search_running = False
        self.cancel_event = threading.Event()
        self.scan_reports: list[ScanReport] = []
        self.current_step = 0
        self.total_steps = 0

        # load persisted settings (if any) and pass to searcher
        self.settings = load_settings()
        self.searcher = OSINTSearcher(max_requests_per_minute=25, settings=self.settings)
        self.setup_gui()

    def setup_gui(self) -> None:
        style = ttk.Style()
        if "vista" in style.theme_names():
            style.theme_use("vista")

        header = tk.Frame(self.root, bg="#2C3E50", height=56)
        header.pack(fill=tk.X)
        header.pack_propagate(False)
        tk.Label(
            header,
            text="Advanced OSINT Tool",
            font=("Segoe UI", 18, "bold"),
            fg="white",
            bg="#2C3E50",
        ).pack(side=tk.LEFT, padx=16, pady=10)

        # settings button
        ttk.Button(header, text="Settings", command=self.open_settings).pack(side=tk.RIGHT, padx=8)

        self.status_var = tk.StringVar(value="Ready")
        tk.Label(header, textvariable=self.status_var, font=("Segoe UI", 10), fg="#BDC3C7", bg="#2C3E50").pack(
            side=tk.RIGHT, padx=16
        )

        main_frame = tk.Frame(self.root)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=10)

        left_container = tk.Frame(main_frame, width=260)
        left_container.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        left_container.pack_propagate(False)

        canvas = tk.Canvas(left_container, highlightthickness=0)
        scrollbar = ttk.Scrollbar(left_container, orient="vertical", command=canvas.yview)
        left_frame = tk.Frame(canvas)
        left_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=left_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        tk.Label(left_frame, text="Targets", font=("Segoe UI", 11, "bold")).pack(anchor=tk.W, pady=(0, 8))
        for option in INPUT_PLACEHOLDERS:
            var = tk.BooleanVar(value=False)
            ttk.Checkbutton(
                left_frame,
                text=option,
                variable=var,
                command=lambda o=option, v=var: self.update_option(o, v.get()),
            ).pack(anchor=tk.W, pady=2)
            self.option_vars[option] = var

        ttk.Separator(left_frame, orient="horizontal").pack(fill=tk.X, pady=12)
        tk.Label(left_frame, text="Search Engines", font=("Segoe UI", 11, "bold")).pack(anchor=tk.W, pady=(0, 8))

        for engine, enabled in {
            "Google": True,
            "DuckDuckGo": True,
            "Yandex": False,
            "Bing": True,
        }.items():
            var = tk.BooleanVar(value=enabled)
            ttk.Checkbutton(left_frame, text=engine, variable=var).pack(anchor=tk.W, pady=2)
            self.engine_vars[engine] = var

        self.google_dork_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            left_frame,
            text="Google Dorking (best OSINT dorks, aggressive)",
            variable=self.google_dork_var,
        ).pack(anchor=tk.W, pady=6)

        self.safe_mode_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            left_frame,
            text="Safe mode (sequential search + reduced aggression)",
            variable=self.safe_mode_var,
        ).pack(anchor=tk.W, pady=6)

        self.auto_disable_var = tk.BooleanVar(value=self.settings.get("AUTO_DISABLE_ENGINES", True))
        ttk.Checkbutton(
            left_frame,
            text="Auto-disable blocked engines",
            variable=self.auto_disable_var,
        ).pack(anchor=tk.W, pady=6)

        ttk.Separator(left_frame, orient="horizontal").pack(fill=tk.X, pady=12)
        tk.Label(left_frame, text="Modules", font=("Segoe UI", 11, "bold")).pack(anchor=tk.W, pady=(0, 8))

        self.deep_scan_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(left_frame, text="Deep recon (DNS/WHOIS/HIBP/etc.)", variable=self.deep_scan_var).pack(
            anchor=tk.W, pady=2
        )

        self.shodan_var = tk.BooleanVar(value=False)
        shodan_state = "normal" if self.searcher.shodan_api else "disabled"
        self.shodan_check = ttk.Checkbutton(
            left_frame, text="Shodan (IP/Domain)", variable=self.shodan_var, state=shodan_state
        )
        self.shodan_check.pack(anchor=tk.W, pady=2)
        # hint label shown when no key/config
        self.shodan_hint_label = tk.Label(left_frame, text="Set SHODAN_API_KEY", font=("Segoe UI", 8), fg="#7F8C8D")
        if not self.searcher.shodan_api:
            self.shodan_hint_label.pack(anchor=tk.W)

        self.parallel_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(left_frame, text="Parallel engine search", variable=self.parallel_var).pack(anchor=tk.W, pady=2)

        right_frame = tk.Frame(main_frame)
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        inputs_card = ttk.LabelFrame(right_frame, text="Target Values", padding=10)
        inputs_card.pack(fill=tk.X, pady=(0, 8))

        self.inputs_inner = tk.Frame(inputs_card)
        self.inputs_inner.pack(fill=tk.X)
        for label, placeholder in INPUT_PLACEHOLDERS.items():
            self.create_input_field(label, placeholder)

        button_frame = tk.Frame(right_frame)
        button_frame.pack(fill=tk.X, pady=6)

        self.search_btn = ttk.Button(button_frame, text="Start Scan", command=self.start_search)
        self.search_btn.pack(side=tk.LEFT, padx=(0, 6))

        self.cancel_btn = ttk.Button(button_frame, text="Cancel", command=self.cancel_search, state="disabled")
        self.cancel_btn.pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(button_frame, text="Save TXT", command=self.save_report_txt).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(button_frame, text="Save JSON", command=self.save_report_json).pack(side=tk.LEFT)

        self.progress = ttk.Progressbar(right_frame, orient="horizontal", mode="determinate")
        self.progress.pack(fill=tk.X, pady=6)

        output_card = ttk.LabelFrame(right_frame, text="Results", padding=6)
        output_card.pack(fill=tk.BOTH, expand=True)

        self.output_text = tk.Text(output_card, height=28, wrap=tk.WORD, font=("Consolas", 10))
        out_scroll = ttk.Scrollbar(output_card, orient="vertical", command=self.output_text.yview)
        self.output_text.configure(yscrollcommand=out_scroll.set)
        self.output_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        out_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.hide_all_inputs()

    def update_option(self, option: str, checked: bool) -> None:
        if checked:
            self.show_input(option)
        else:
            self.hide_input(option)

    def open_settings(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("Settings")
        win.geometry("480x420")
        win.transient(self.root)

        tk.Label(win, text="API Keys and Settings", font=("Segoe UI", 12, "bold")).pack(anchor=tk.W, padx=12, pady=(12, 6))

        frame = tk.Frame(win)
        frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=6)

        tk.Label(frame, text="Shodan API Key:", width=14, anchor=tk.W).grid(row=0, column=0, sticky=tk.W, pady=6)
        shodan_entry = ttk.Entry(frame)
        shodan_entry.grid(row=0, column=1, sticky=tk.EW, padx=6)
        shodan_entry.insert(0, self.settings.get("SHODAN_API_KEY", ""))

        ttk.Separator(frame, orient="horizontal").grid(row=1, column=0, columnspan=2, sticky=tk.EW, pady=8)

        tk.Label(frame, text="HTTP/HTTPS Proxy:", width=14, anchor=tk.W).grid(row=2, column=0, sticky=tk.W, pady=6)
        proxy_entry = ttk.Entry(frame)
        proxy_entry.grid(row=2, column=1, sticky=tk.EW, padx=6)
        proxy_entry.insert(0, self.settings.get("HTTP_PROXY", ""))
        
        ttk.Separator(frame, orient="horizontal").grid(row=3, column=0, columnspan=2, sticky=tk.EW, pady=8)

        self.use_tor_var = tk.BooleanVar(value=self.settings.get("USE_TOR", False))
        ttk.Checkbutton(frame, text="Use Tor for dark web search", variable=self.use_tor_var).grid(
            row=4, column=0, columnspan=2, sticky=tk.W, pady=6
        )

        tk.Label(frame, text="Tor SOCKS5 Proxy:", width=14, anchor=tk.W).grid(row=5, column=0, sticky=tk.W, pady=6)
        tor_entry = ttk.Entry(frame)
        tor_entry.grid(row=5, column=1, sticky=tk.EW, padx=6)
        tor_entry.insert(0, self.settings.get("TOR_PROXY_URL", "socks5://127.0.0.1:9050"))

        auto_disable_setting = tk.BooleanVar(value=self.settings.get("AUTO_DISABLE_ENGINES", True))
        ttk.Checkbutton(
            frame,
            text="Auto-disable blocked engines",
            variable=auto_disable_setting,
        ).grid(row=6, column=0, columnspan=2, sticky=tk.W, pady=6)

        frame.columnconfigure(1, weight=1)

        btn_frame = tk.Frame(win)
        btn_frame.pack(fill=tk.X, padx=12, pady=(6, 12))
        ttk.Button(btn_frame, text="Save", command=lambda: self._apply_settings(
            win,
            shodan_entry.get().strip(),
            proxy_entry.get().strip(),
            self.use_tor_var.get(),
            tor_entry.get().strip(),
            auto_disable_setting.get(),
        )).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(btn_frame, text="Cancel", command=win.destroy).pack(side=tk.RIGHT)

    def _apply_settings(self, win: tk.Toplevel, shodan_key: str, http_proxy: str, use_tor: bool, tor_proxy: str, auto_disable: bool) -> None:
        # persist and update runtime objects
        self.settings["SHODAN_API_KEY"] = shodan_key
        self.settings["HTTP_PROXY"] = http_proxy
        self.settings["USE_TOR"] = use_tor
        self.settings["TOR_PROXY_URL"] = tor_proxy if tor_proxy else "socks5://127.0.0.1:9050"
        self.settings["AUTO_DISABLE_ENGINES"] = auto_disable
        save_settings(self.settings)

        # update HTTP/HTTPS proxy if set
        if http_proxy:
            proxies = {"http": http_proxy, "https": http_proxy}
            self.searcher.session.proxies.update(proxies)
            logging.info(f"HTTP proxy configured: {http_proxy}")
        else:
            self.searcher.session.proxies.clear()

        # update Shodan client
        if SHODAN_AVAILABLE and shodan_key:
            try:
                self.searcher.shodan_api = shodan.Shodan(shodan_key)
            except Exception:
                logging.exception("Failed to initialize Shodan client with provided key")
                self.searcher.shodan_api = None
        else:
            self.searcher.shodan_api = None
        self.searcher.auto_disable = auto_disable

        # reinitialize Tor session if toggled
        if use_tor and tor_proxy:
            self.searcher._init_tor_session()
        else:
            self.searcher.tor_session = None

        # update UI elements for shodan availability
        if self.searcher.shodan_api:
            self.shodan_check.configure(state="normal")
            self.shodan_hint_label.pack_forget()
        else:
            self.shodan_check.configure(state="disabled")
            self.shodan_hint_label.pack(anchor=tk.W)

        win.destroy()

    def create_input_field(self, label: str, placeholder: str) -> None:
        frame = tk.Frame(self.inputs_inner)
        frame.pack(fill=tk.X, pady=3)

        tk.Label(frame, text=f"{label}:", width=12, anchor=tk.W).pack(side=tk.LEFT)
        entry = ttk.Entry(frame)
        entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        entry.insert(0, placeholder)
        entry.bind("<FocusIn>", lambda _e, ent=entry, ph=placeholder: self._clear_placeholder(ent, ph))
        entry.bind("<FocusOut>", lambda _e, ent=entry, ph=placeholder: self._restore_placeholder(ent, ph))

        widgets: dict[str, Any] = {"frame": frame, "entry": entry, "placeholder": placeholder}
        if label == "Image":
            ttk.Button(frame, text="Browse", command=lambda ent=entry: self._browse_image(ent)).pack(side=tk.LEFT)

        self.input_fields[label] = widgets
        self.hide_input(label)

    def _clear_placeholder(self, entry: ttk.Entry, placeholder: str) -> None:
        if entry.get() == placeholder:
            entry.delete(0, tk.END)

    def _restore_placeholder(self, entry: ttk.Entry, placeholder: str) -> None:
        if not entry.get().strip():
            entry.insert(0, placeholder)

    def _browse_image(self, entry: ttk.Entry) -> None:
        path = filedialog.askopenfilename(
            title="Select image",
            filetypes=[("Image files", "*.png *.jpg *.jpeg *.gif *.bmp *.webp"), ("All files", "*.*")],
        )
        if path:
            entry.delete(0, tk.END)
            entry.insert(0, path)

    def show_input(self, label: str) -> None:
        self.input_fields[label]["frame"].pack(fill=tk.X, pady=3)

    def hide_input(self, label: str) -> None:
        self.input_fields[label]["frame"].pack_forget()

    def hide_all_inputs(self) -> None:
        for label in self.input_fields:
            self.hide_input(label)

    def _get_input_value(self, option: str) -> str | None:
        field = self.input_fields.get(option)
        if not field:
            return None
        value = field["entry"].get().strip()
        if not value or value == field["placeholder"]:
            return None
        return value

    def _validate_value(self, option: str, value: str) -> bool:
        if option == "Domain":
            value = normalize_domain(value)
        pattern = VALIDATORS.get(option)
        if pattern and not pattern.match(value):
            self.append_output(f"Invalid {option.lower()} format: {value}\n")
            return False
        return True

    def append_output(self, text: str) -> None:
        self.root.after(0, self._append_output, text)

    def _append_output(self, text: str) -> None:
        self.output_text.insert(tk.END, text)
        self.output_text.see(tk.END)

    def set_status(self, text: str) -> None:
        self.root.after(0, self.status_var.set, text)

    def update_progress(self, current: int, total: int) -> None:
        value = (current / total) * 100 if total else 0
        self.root.after(0, lambda: self.progress.configure(value=value))

    def _reset_progress_counters(self, total: int) -> None:
        self.current_step = 0
        self.total_steps = total
        self.update_progress(0, total)

    def _increment_progress(self, steps: int = 1) -> None:
        self.current_step += steps
        if self.current_step > self.total_steps:
            self.current_step = self.total_steps
        self.update_progress(self.current_step, self.total_steps)

    def set_search_state(self, running: bool) -> None:
        self.search_running = running
        self.root.after(0, lambda: self.search_btn.configure(state="disabled" if running else "normal"))
        self.root.after(0, lambda: self.cancel_btn.configure(state="normal" if running else "disabled"))

    def cancel_search(self) -> None:
        self.cancel_event.set()
        self.set_status("Cancelling…")

    def start_search(self) -> None:
        if self.search_running:
            return

        selected_options = [opt for opt, var in self.option_vars.items() if var.get()]
        selected_engines = [eng for eng, var in self.engine_vars.items() if var.get()]
        use_shodan = self.shodan_var.get() and self.searcher.shodan_api is not None
        deep_scan = self.deep_scan_var.get()

        if not selected_options:
            self.output_text.delete("1.0", tk.END)
            self.append_output("Select at least one target type.\n")
            return

        if not selected_engines and not use_shodan and not deep_scan:
            self.output_text.delete("1.0", tk.END)
            self.append_output("Enable engines, Shodan, or deep recon.\n")
            return

        self.output_text.delete("1.0", tk.END)
        self.scan_reports.clear()
        self.progress.configure(value=0)
        self.cancel_event.clear()
        self.set_search_state(True)
        self.set_status("Scanning…")

        threading.Thread(
            target=self.perform_search,
            args=(selected_options, selected_engines, use_shodan, deep_scan),
            daemon=True,
        ).start()

    def perform_search(
        self,
        selected_options: list[str],
        selected_engines: list[str],
        use_shodan: bool,
        deep_scan: bool,
    ) -> None:
        try:
            active_inputs: dict[str, str] = {}
            for option in selected_options:
                if option == "Image":
                    continue

                value = self._get_input_value(option)
                if not value:
                    continue
                if option == "Domain":
                    value = normalize_domain(value)
                if not self._validate_value(option, value):
                    continue
                active_inputs[option] = value

            cross_queries = self.searcher.build_cross_reference_queries(active_inputs) if len(active_inputs) > 1 else []

            safe_mode = self.safe_mode_var.get()
            total_steps = 0
            for option, value in active_inputs.items():
                if deep_scan:
                    total_steps += 1
                if selected_engines:
                    queries = self.searcher.build_queries(option, value)
                    total_steps += len(queries) * len(selected_engines)
                    if not safe_mode and self.google_dork_var.get() and "Google" in selected_engines:
                        dork_queries = self.searcher.build_dork_queries(option, value)
                        total_steps += len(dork_queries)
                if use_shodan and option in {"IP", "Domain"}:
                    total_steps += 1

            if selected_engines:
                total_steps += len(cross_queries) * len(selected_engines)

            self._reset_progress_counters(total_steps)
            started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.searcher.safe_mode = safe_mode
            self.searcher.auto_disable = self.auto_disable_var.get()
            self.append_output(f"OSINT scan started at {started}\n")
            self.append_output(
                f"Mode: {'safe sequential' if safe_mode else ('parallel' if self.parallel_var.get() else 'sequential')} engines\n\n"
            )

            for option in selected_options:
                if self.cancel_event.is_set():
                    break

                if option == "Image":
                    value = self._get_input_value(option)
                else:
                    value = active_inputs.get(option)

                if option != "Image" and not value:
                    self.append_output(f"Skipping {option}: no value provided.\n")
                    continue

                report = ScanReport(target_type=option, target_value=value or "", started_at=started)
                self.append_output(f"\n{'=' * 70}\nTARGET: {option.upper()} — {value or 'N/A'}\n{'=' * 70}\n")

                if option == "Image":
                    self._search_image(value)
                    self._increment_progress()
                    continue

                if deep_scan:
                    self._increment_progress()
                    self.set_status(f"Deep recon: {option}")
                    self.append_output("\n[Deep Recon]\n")
                    enrichment = self.searcher.enrichment.run(option, value or "", self.cancel_event)
                    report.enrichment = enrichment
                    self._display_enrichment(enrichment)

                if selected_engines and not self.cancel_event.is_set():
                    self.set_status(f"Searching engines: {option}")
                    queries = self.searcher.build_queries(option, value)

                    safe_mode = self.safe_mode_var.get()
                    dork_queries: list[str] = []
                    if not safe_mode and self.google_dork_var.get() and "Google" in selected_engines:
                        dork_queries = self.searcher.build_dork_queries(option, value)

                    if self.parallel_var.get() and not safe_mode:
                        self.append_output(f"\n[Engines] Parallel search ({', '.join(selected_engines)})\n")
                        web_results = self.searcher.search_all_engines(
                            queries,
                            selected_engines,
                            self.cancel_event,
                            max_workers=2 if safe_mode else 4,
                            progress_callback=self._increment_progress,
                        )
                        if dork_queries:
                            self.append_output("\n[Google Dorks] Running OSINT dork queries on Google\n")
                            web_results.extend(
                                self.searcher.search_all_engines(
                                    dork_queries,
                                    ["Google"],
                                    self.cancel_event,
                                    max_workers=2,
                                    progress_callback=self._increment_progress,
                                )
                            )
                    else:
                        web_results = []
                        for engine in selected_engines:
                            if self.cancel_event.is_set():
                                break
                            self.append_output(f"\n[{engine}] Searching…\n")
                            for query in queries:
                                web_results.extend(self.searcher.search(query, engine, self.cancel_event))
                                self._increment_progress()
                        if dork_queries:
                            self.append_output("\n[Google Dorks] Searching Google dork queries…\n")
                            for query in dork_queries:
                                web_results.extend(self.searcher.search(query, "Google", self.cancel_event))
                                self._increment_progress()
                        web_results = dedupe_results(web_results)

                    report.results.extend(web_results)
                    self._display_web_results(web_results)

                if use_shodan and option in {"IP", "Domain"} and value and not self.cancel_event.is_set():
                    self._increment_progress()
                    self.append_output("\n[Shodan]\n")
                    shodan_query = value if option == "IP" else f"hostname:{value}"
                    shodan_results = self.searcher.search_shodan(shodan_query, self.cancel_event)
                    report.results.extend(shodan_results)
                    self._display_web_results(shodan_results, source_label="Shodan")

                report.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.scan_reports.append(report)

            if cross_queries and selected_engines and not self.cancel_event.is_set():
                self.append_output("\n[Cross Reference Search]\n")
                self.set_status("Cross checking selected inputs")
                cross_results: list[SearchResult] = []
                if self.parallel_var.get():
                    queries = [query for _label, query in cross_queries]
                    cross_results = self.searcher.search_all_engines(
                        queries,
                        selected_engines,
                        self.cancel_event,
                        max_workers=4,
                        progress_callback=self._increment_progress,
                    )
                else:
                    for engine in selected_engines:
                        if self.cancel_event.is_set():
                            break
                        self.append_output(f"\n[{engine}] Cross reference search…\n")
                        for _label, query in cross_queries:
                            cross_results.extend(self.searcher.search(query, engine, self.cancel_event))
                            self._increment_progress()
                    cross_results = dedupe_results(cross_results)

                self._display_web_results(cross_results, source_label="Cross Reference")
                cross_report = ScanReport(
                    target_type="Cross Reference",
                    target_value=", ".join(f"{k}={v}" for k, v in active_inputs.items()),
                    started_at=started,
                )
                cross_report.results.extend(cross_results)
                cross_report.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.scan_reports.append(cross_report)

            if self.cancel_event.is_set():
                self.append_output(f"\n{'=' * 70}\nScan cancelled.\n")
                self.set_status("Cancelled")
            else:
                self.append_output(f"\n{'=' * 70}\nScan complete — {len(self.scan_reports)} target(s) processed.\n")
                self.update_progress(total_steps, total_steps)
                self.set_status("Complete")

        except Exception as exc:
            logging.exception("Scan failed")
            self.append_output(f"\nUnexpected error: {exc}\n")
            self.set_status("Error")
        finally:
            self.set_search_state(False)

    def _search_image(self, image_path: str | None) -> None:
        if not image_path:
            self.append_output("Image search requires a file path or image URL.\n")
            return

        self.append_output(f"Reverse image lookup for: {image_path}\n")
        try:
            image_bytes, filename, source_url = self._get_image_bytes(image_path)
        except Exception as exc:
            self.append_output(f"Failed to load image: {exc}\n")
            return

        self.append_output("Searching Yandex Images...\n")
        try:
            yandex_results = self._reverse_image_search_yandex(image_bytes, filename)
            if yandex_results:
                self._display_web_results(yandex_results, source_label="Yandex Image Search")
            else:
                self.append_output("  No matches found from Yandex, or the service blocked the request.\n")
        except Exception as exc:
            self.append_output(f"  Yandex image search failed: {exc}\n")
            yandex_results = []

        self.append_output("\nSearching Google Images fallback...\n")
        google_results: list[SearchResult] = []
        try:
            google_results = self._reverse_image_search_google(image_bytes, filename)
            if google_results:
                self._display_web_results(google_results, source_label="Google Image Search")
            else:
                self.append_output("  No matches found from Google, or the service blocked the request.\n")
        except Exception as exc:
            self.append_output(f"  Google image search failed: {exc}\n")

        self.append_output("\nSearching Bing Visual Search fallback...\n")
        bing_results: list[SearchResult] = []
        try:
            bing_results = self._reverse_image_search_bing(image_bytes, filename, source_url)
            if bing_results:
                self._display_web_results(bing_results, source_label="Bing Visual Search")
            else:
                self.append_output("  No matches found from Bing, or the service blocked the request.\n")
        except Exception as exc:
            self.append_output(f"  Bing image search failed: {exc}\n")

        if not yandex_results and not google_results and not bing_results:
            self.append_output("\nIf the automated search does not return results, try uploading the image manually to:\n")
            for name, url in {
                "Google Images": "https://images.google.com/",
                "TinEye": "https://tineye.com/",
                "Yandex Images": "https://yandex.com/images/",
                "Bing Visual Search": "https://www.bing.com/visualsearch",
            }.items():
                self.append_output(f"  {name}: {url}\n")

    def _get_image_bytes(self, image_path: str) -> tuple[bytes, str, str | None]:
        if image_path.lower().startswith(("http://", "https://")):
            return self._fetch_remote_image(image_path)

        path_obj = Path(image_path)
        if not path_obj.is_file():
            raise FileNotFoundError("Local image file not found")

        return path_obj.read_bytes(), path_obj.name, None

    def _fetch_remote_image(self, image_url: str) -> tuple[bytes, str, str]:
        parsed = urlparse(image_url)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("Only http(s) URLs are supported for remote images")

        session = self.searcher.session
        headers = _default_headers()
        headers["Referer"] = image_url

        response = session.head(image_url, allow_redirects=True, timeout=12, headers=headers)
        content_type = response.headers.get("Content-Type", "")
        if content_type.startswith("image/") or Path(parsed.path).suffix.lower() in {
            ".jpg",
            ".jpeg",
            ".png",
            ".gif",
            ".webp",
            ".bmp",
            ".svg",
        }:
            image_bytes, filename = self._download_image(image_url, headers)
            return image_bytes, filename, image_url

        self.append_output("  Remote URL appears to be a page, trying to extract the image from page metadata...\n")
        image_bytes, filename, extracted_url = self._fetch_image_from_page(image_url, headers)
        return image_bytes, filename, extracted_url

    def _download_image(self, image_url: str, headers: dict[str, str]) -> tuple[bytes, str, str | None]:
        response = self.searcher.session.get(image_url, allow_redirects=True, timeout=20, headers=headers)
        response.raise_for_status()
        content_type = response.headers.get("Content-Type", "")
        suffix = Path(urlparse(image_url).path).suffix
        if not suffix:
            suffix = mimetypes.guess_extension(content_type.split(";")[0].strip()) or ".jpg"
        filename = Path(urlparse(image_url).path).name or f"image{suffix}"
        return response.content, filename, image_url

    def _fetch_image_from_page(self, page_url: str, headers: dict[str, str]) -> tuple[bytes, str, str]:
        response = self.searcher.session.get(page_url, timeout=20, headers=headers)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")

        image_src = None
        for attr in ("og:image", "twitter:image", "image", "og:image:secure_url"):
            tag = soup.find("meta", property=attr) or soup.find("meta", attrs={"name": attr})
            if tag and tag.get("content"):
                image_src = tag["content"].strip()
                break

        if not image_src:
            image_tag = soup.find("img")
            if image_tag and image_tag.get("src"):
                image_src = image_tag["src"].strip()

        if not image_src:
            raise RuntimeError("No image found on the provided page URL")

        if image_src.startswith("//"):
            image_src = f"https:{image_src}"
        elif image_src.startswith("/"):
            origin = f"{urlparse(page_url).scheme}://{urlparse(page_url).netloc}"
            image_src = origin + image_src

        return self._download_image(image_src, headers)

    def _reverse_image_search_google(self, image_bytes: bytes, filename: str) -> list[SearchResult]:
        files = {"encoded_image": (filename, image_bytes, "application/octet-stream")}
        headers = _default_headers()
        headers["Referer"] = "https://www.google.com/"
        params = {"hl": "en"}

        self.searcher.limiter.acquire()
        response = self.searcher.session.post(
            "https://www.google.com/searchbyimage/upload",
            params=params,
            files=files,
            headers=headers,
            allow_redirects=True,
            timeout=30,
        )
        response.raise_for_status()

        soup = BeautifulSoup(response.text, "html.parser")
        results: list[SearchResult] = []
        seen: set[str] = set()

        # Primary Google-style search result extraction
        for result in self.searcher._extract_google_results(soup, "Google"):
            if result.url and result.url not in seen:
                seen.add(result.url)
                results.append(result)
                if len(results) >= 12:
                    break

        # Fallback to raw image result links if no extracted results were found
        if not results:
            for link in soup.select("a[href]"):
                href = link.get("href")
                if not href or not href.startswith("http"):
                    continue
                if href in seen:
                    continue
                query = parse_qs(urlparse(href).query)
                image_url = query.get("imgrefurl") or query.get("q")
                if not image_url:
                    continue
                target = image_url[0]
                if target in seen:
                    continue
                seen.add(target)
                title = link.get_text(strip=True) or target
                results.append(
                    SearchResult(
                        title=title,
                        url=target,
                        description="Google reverse image candidate",
                        source="Google",
                    )
                )
                if len(results) >= 12:
                    break

        return results

    def _reverse_image_search_bing(self, image_bytes: bytes, filename: str, source_url: str | None = None) -> list[SearchResult]:
        headers = _default_headers()
        headers["Referer"] = "https://www.bing.com/"
        self.searcher.limiter.acquire()

        if source_url:
            query_url = f"https://www.bing.com/images/search?q=imgurl:{quote(source_url, safe='')}"
            response = self.searcher.session.get(query_url, headers=headers, timeout=30)
        else:
            files = {"imgBin": (filename, image_bytes, "application/octet-stream")}
            response = self.searcher.session.post(
                "https://www.bing.com/images/visualsearch",
                files=files,
                headers=headers,
                timeout=30,
            )

        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
        results: list[SearchResult] = []
        seen: set[str] = set()

        for anchor in soup.select("a.iusc, a[href*='/images/search?']"):
            href = anchor.get("href")
            if not href:
                continue
            if not href.startswith("http"):
                href = f"https://www.bing.com{href}"
            if href in seen:
                continue
            seen.add(href)
            title = anchor.get_text(strip=True) or href
            results.append(
                SearchResult(title=title, url=href, description="Bing reverse image candidate", source="Bing")
            )
            if len(results) >= 12:
                break

        if not results:
            for link in soup.select("a[href]"):
                href = link.get("href")
                if not href or not href.startswith("http"):
                    continue
                if href in seen or "bing.com" in href:
                    continue
                seen.add(href)
                title = link.get_text(strip=True) or href
                results.append(
                    SearchResult(title=title, url=href, description="Bing candidate", source="Bing")
                )
                if len(results) >= 8:
                    break

        return results

    def _reverse_image_search_yandex(self, image_bytes: bytes, filename: str) -> list[SearchResult]:
        files = {"upfile": (filename, image_bytes, "application/octet-stream")}
        params = {"rpt": "imageview"}
        headers = _default_headers()

        self.searcher.limiter.acquire()
        response = self.searcher.session.post(
            "https://yandex.com/images/search",
            params=params,
            files=files,
            headers=headers,
            timeout=25,
        )
        response.raise_for_status()

        soup = BeautifulSoup(response.text, "html.parser")
        results: list[SearchResult] = []
        seen: set[str] = set()

        for link in soup.select(".CbirSites-Item a, .CbirSimilar a, .serp-item__link, .serp-item a[href]"):
            href = link.get("href")
            if not href or not href.startswith("http"):
                continue
            if href in seen:
                continue
            seen.add(href)
            title = link.get_text(strip=True) or href
            results.append(
                SearchResult(title=title, url=href, description="Yandex reverse image match", source="Yandex")
            )
            if len(results) >= 12:
                break

        if not results:
            for link in soup.select("a[href]"):
                href = link.get("href")
                if not href or not href.startswith("http"):
                    continue
                if href in seen or "yandex" in href:
                    continue
                seen.add(href)
                title = link.get_text(strip=True) or href
                results.append(
                    SearchResult(title=title, url=href, description="Yandex reverse image candidate", source="Yandex")
                )
                if len(results) >= 8:
                    break

        return results

    def _display_enrichment(self, items: list[dict[str, Any]]) -> None:
        if not items:
            self.append_output("  No enrichment data.\n")
            return
        for item in items:
            module = item.get("module", "Module")
            payload = {k: v for k, v in item.items() if k != "module"}
            self.append_output(f"  • {module}: {json.dumps(payload, default=str)}\n")

    def _display_web_results(self, results: list[SearchResult], source_label: str | None = None) -> None:
        label = source_label or "Combined"
        self.append_output(f"\n[{label}] {len(results)} unique result(s)\n")
        if not results:
            self.append_output("  No results (blocked, rate-limited, or layout changed).\n")
            return

        by_source: dict[str, list[SearchResult]] = {}
        for result in results:
            by_source.setdefault(result.source or "Unknown", []).append(result)

        shown = 0
        limit = 8
        for source, batch in by_source.items():
            self.append_output(f"\n  Source: {source}\n")
            for result in batch:
                if shown >= limit:
                    break
                shown += 1
                self.append_output(f"    {shown}. {result.title}\n")
                if result.url:
                    self.append_output(f"       {result.url}\n")
                if result.description:
                    desc = result.description[:200] + ("…" if len(result.description) > 200 else "")
                    self.append_output(f"       {desc}\n")

        if len(results) > limit:
            self.append_output(f"\n  … and {len(results) - limit} more.\n")

    def save_report_txt(self) -> None:
        report = self.output_text.get("1.0", tk.END).strip()
        if not report:
            messagebox.showinfo("Save", "No results to save.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=f"osint_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            filetypes=[("Text", "*.txt"), ("All", "*.*")],
        )
        if path:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(report)
            messagebox.showinfo("Save", f"Saved to:\n{path}")

    def save_report_json(self) -> None:
        if not self.scan_reports:
            messagebox.showinfo("Save", "No structured data yet — run a scan first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile=f"osint_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            filetypes=[("JSON", "*.json"), ("All", "*.*")],
        )
        if path:
            payload = {
                "generated_at": datetime.now().isoformat(),
                "scans": [report.to_dict() for report in self.scan_reports],
            }
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, default=str)
            messagebox.showinfo("Save", f"Saved to:\n{path}")


def main() -> None:
    root = tk.Tk()
    OSINTGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
