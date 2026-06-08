
# Advanced OSINT Tool

Version: Open Source Community Edition

## Overview

Advanced OSINT Tool is a desktop-based Open Source Intelligence (OSINT) reconnaissance platform written in Python with a Tkinter GUI. The project is designed to collect, enrich, correlate, and organize publicly accessible information from multiple sources while providing a user-friendly workflow for investigators, researchers, analysts, students, and bug bounty participants.

The tool supports:

- Username reconnaissance
- Email intelligence gathering
- Phone number analysis
- Domain reconnaissance
- IP intelligence
- MAC vendor identification
- Location geocoding
- Cross-reference correlation
- Search engine aggregation
- DNS and WHOIS enrichment
- Certificate Transparency reconnaissance
- Shodan integration
- Report generation

---

## Features

### Multi-Target Investigation

Supported target types:

- Username
- Email Address
- Phone Number
- IP Address
- MAC Address
- Domain
- Geographic Location
- Image Input (GUI supported)

### Search Engine Aggregation

The tool can query multiple search engines:

- Google
- DuckDuckGo
- Bing
- Yandex

### Deep Reconnaissance Modules

When Deep Recon is enabled, the tool performs additional enrichment such as:

#### Username Investigation

- Social profile discovery
- Presence checks across major platforms
- Account correlation

Supported platforms include:

- GitHub
- GitLab
- Reddit
- X/Twitter
- Instagram
- TikTok
- Pinterest
- Medium
- Dev.to
- Keybase
- Hacker News
- Steam

#### Email Intelligence

- Email parsing
- Domain extraction
- MX record lookup
- Domain correlation
- DNS enrichment

#### IP Intelligence

- Reverse DNS lookup
- Hostname discovery
- Geolocation lookup
- ASN information
- ISP information
- Organization identification

#### Domain Intelligence

- DNS records
  - A
  - AAAA
  - MX
  - NS
  - TXT

- WHOIS lookup
- Certificate Transparency (crt.sh)
- Subdomain discovery

#### MAC Address Intelligence

- Vendor lookup using OUI information

#### Location Intelligence

- OpenStreetMap geocoding
- Coordinate discovery

#### Phone Intelligence

- Number normalization
- E.164 formatting
- Carrier estimation
- Reverse lookup attempts
- Investigation dorks generation

---

## Correlation Engine

One of the most powerful capabilities of the project is cross-reference searching.

Examples:

- Email ↔ Domain
- Username ↔ Domain
- Phone ↔ Domain
- Domain ↔ IP
- Email ↔ Username
- Email ↔ Phone
- Username ↔ Phone
- Domain ↔ Location

The tool automatically generates correlation searches designed to uncover relationships between provided targets.

---

## Google Dorking Mode

The application includes an aggressive Google Dorking mode.

Examples include:

- Data leak searches
- Paste site searches
- Repository searches
- Credential exposure searches
- Contact discovery searches
- Profile discovery searches

Use responsibly and only within authorized investigations.

---

## Shodan Integration

Optional support for Shodan is included.

Capabilities:

- Infrastructure discovery
- Host intelligence
- Service enumeration
- Banner collection
- Geographic information
- Organization information

### Configuration

Set either:

Environment Variable:

SHODAN_API_KEY=YOUR_KEY

or

Use the GUI Settings panel.

---

## Tor Support

The project includes optional Tor routing support.

Features:

- SOCKS5 proxy support
- Separate Tor session handling
- Dark-web search routing capability
- Privacy-focused investigations

Default:

socks5://127.0.0.1:9050

---

## Performance Features

### Parallel Search Mode

- Concurrent search engine requests
- Faster investigations
- Multi-threaded execution

### Safe Mode

- Reduced request frequency
- Sequential execution
- Lower detection risk
- Improved stability

### Intelligent Rate Limiting

The application implements:

- Global request limits
- Per-host throttling
- Exponential backoff
- Retry handling
- Temporary engine disabling

---

## Reporting

The application supports report generation in:

- TXT
- JSON

Reports contain:

- Investigation metadata
- Search results
- Enrichment data
- Correlation findings
- Timestamps

---

## Dependencies

Core libraries:

- requests
- beautifulsoup4
- tkinter

Optional libraries:

- shodan
- dnspython
- python-whois
- googlesearch-python

Example installation:

pip install requests beautifulsoup4 shodan dnspython python-whois googlesearch-python

---

## Project Architecture

SearchResult
    └── Result container

ScanReport
    └── Investigation report object

RateLimiter
    └── Request management

OSINTEnrichment
    └── Direct intelligence modules

OSINTSearcher
    └── Search aggregation engine

OSINTGUI
    └── Desktop interface

---

## Security and Ethical Use

This project is intended for:

- OSINT research
- Security assessments
- Academic learning
- Asset discovery
- Bug bounty reconnaissance
- Authorized investigations

Users must:

- Follow applicable laws
- Respect privacy regulations
- Obtain authorization when required
- Avoid unauthorized access attempts
- Use collected information responsibly

The maintainers are not responsible for misuse of this software.

---

## Recommended Use Cases

### Bug Bounty Recon

- Asset discovery
- Subdomain intelligence
- Infrastructure mapping
- Target correlation

### Threat Intelligence

- Actor profiling
- Username tracking
- Infrastructure analysis

### Digital Investigations

- Public footprint discovery
- Social presence analysis
- Contact intelligence

### Research

- Academic studies
- Security education
- OSINT training

---

## Known Limitations

- Search engine layouts may change.
- Some engines may rate limit requests.
- WHOIS availability varies by TLD.
- Certain enrichment services may impose quotas.
- Public data quality depends on source availability.

---

## Future Roadmap

Potential future improvements:

- VirusTotal integration
- Censys integration
- HaveIBeenPwned integration
- Export to HTML/PDF
- Graph visualization
- Entity relationship mapping
- Additional OSINT providers
- Screenshot capture
- IOC enrichment

---

## Disclaimer

This software is provided for educational, defensive, research, and authorized investigative purposes only.

Do not use this tool for unauthorized monitoring, privacy violations, illegal access attempts, harassment, or activities that violate applicable laws or terms of service.

By using this software, you accept responsibility for your actions.

---

## License

Add your chosen open-source license here:

- MIT License (recommended)
- Apache 2.0
- GPLv3

