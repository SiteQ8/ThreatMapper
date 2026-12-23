#!/usr/bin/env python3
"""
ThreatMapper Pro 1.0.2, by Ali AlEnezi

Runs nmap on the networks it is given, puts the hosts in order of risk and
writes a report that says where the points of each host came from.
Use it only on networks you own or have written permission to test.
"""

import subprocess
import json
import csv
import html
import os
import re
import xml.etree.ElementTree as ET
import argparse
import sys
import requests
import socket
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote
from concurrent.futures import ThreadPoolExecutor, as_completed
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

REPORT_STYLE = """
:root {
  --ground: #ffffff; --line: #d7dde3; --track: #e6ebef; --ink: #10161c; --soft: #47535f;
  --critical: #a8241b; --high: #ab480a; --medium: #80580d; --low: #1b6847;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--ground); color: var(--ink); font: 16px/1.6 system-ui, -apple-system, 'Segoe UI', sans-serif; }
h1, h2, h3, p, ul { margin: 0; }
h1 { font-size: 1.875rem; line-height: 1.25; }
h2 { font-size: 1.25rem; line-height: 1.35; }
h3 { font-size: 1.0625rem; line-height: 1.45; }
.page { max-width: 1080px; margin: 0 auto; padding: 44px 24px 40px; }
header { padding-bottom: 24px; border-bottom: 2px solid var(--ink); }
header p { margin-top: 6px; color: var(--soft); }
section { padding-top: 36px; }
table { width: 100%; margin-top: 12px; border-collapse: collapse; }
th, td { padding: 12px 20px 12px 0; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
th { color: var(--soft); font-weight: 400; font-size: .875rem; }
.critical { --c: var(--critical); } .high { --c: var(--high); } .medium { --c: var(--medium); } .low, .not-known { --c: var(--low); }
.level { color: var(--c); font-weight: 600; }
.rank b { display: block; font-variant-numeric: tabular-nums; }
.rank td:first-child { width: 14em; }
.rank td:nth-child(2) { width: 17em; }
.points { display: grid; grid-template-columns: minmax(0, 1fr) 2.2em; align-items: center; gap: 12px; }
.points b { text-align: right; }
.bar { height: 8px; background: var(--track); }
.bar i { display: block; height: 100%; background: var(--c); }
.host { padding-top: 28px; }
.host h3 span { color: var(--soft); font-weight: 400; }
.host table { table-layout: fixed; }
.host th, .host td { padding-block: 8px; }
.host th:first-child { width: 30%; }
.host th:nth-child(2) { width: 35%; }
.host td:first-child { font-weight: 600; }
.host ul { margin-top: 12px; padding-left: 1.2em; }
.soft { color: var(--soft); }
footer { margin-top: 44px; padding-top: 18px; border-top: 1px solid var(--line); color: var(--soft); font-size: .9375rem; }
@media (max-width: 720px) {
  .page { padding: 32px 18px; }
  .rank thead { display: none; }
  .rank tr { display: block; padding: 12px 0; border-bottom: 1px solid var(--line); }
  .rank td, .rank td:first-child, .rank td:nth-child(2) { display: block; width: auto; padding: 2px 0; border: 0; }
}
@media print { body { background: #fff; } tr, .host { break-inside: avoid; } }
"""


# the CVE site, and the address of its former software that older configuration files still hold
CVE_SITE = "https://vulnerability.circl.lu/api/vulnerability/search/"
OLD_CVE_SITE = "https://cve.circl.lu/api/cve/"

# -T1 waits 15 seconds between two probes: about half an hour for the 100 most common ports of a
# host, and more than four hours for the 1000 ports that the older configuration files ask for
STEALTH = "-sS -T1 -f -F"
OLD_STEALTH = "-sS -T1 -f"

# the environment variable the password of the mail account may be in, so that no file holds it
MAIL_PASSWORD = "THREATMAPPER_MAIL_PASSWORD"

# nmap has names of its own for three of the services that give points
NMAP_NAMES = {"login": "rlogin", "shell": "rsh", "ms-wbt-server": "rdp"}


def esc(value) -> str:
    """What a host answers is only ever printed as text"""
    return html.escape(str("" if value is None else value), quote=True)


def says_vulnerable(output: str) -> bool:
    """True when a script of nmap reports a flaw. NOT VULNERABLE is a clean result"""
    clean = r"\b(?:NOT|ISN'T)\s+(?:(?:APPEAR|SEEM)\s+(?:TO\s+BE\s+)?)?VULNERABLE"
    return "VULNERABLE" in re.sub(clean, "", output.upper())


def order(version: str) -> List[int]:
    """9.6p1 as [9, 6, 1] and 2.4.0 as [2, 4], so that 9.10 comes after 9.9. A * stands for any number"""
    numbers = [int(n) for n in re.findall(r"\d+", version.replace("*", "999999999"))]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return numbers


def status_of(version: str, product: Dict) -> str:
    """What a CVE record says of one version: affected, unaffected or unknown. The steps are those of the CVE format"""
    ours = order(version)
    for entry in product.get("versions", []):
        if entry.get("versionType") == "git":
            continue
        start = entry.get("version", "")
        if entry.get("lessThan"):
            inside = order(start) <= ours < order(entry["lessThan"])
        elif entry.get("lessThanOrEqual"):
            inside = order(start) <= ours <= order(entry["lessThanOrEqual"])
        else:
            # one version, and not a sentence such as "before 9.8"
            inside = bool(re.fullmatch(r"v?\d[\w.+-]*", start)) and order(start) == ours
        if inside:
            status = entry.get("status", "unknown")
            for change in sorted(entry.get("changes", []), key=lambda c: order(c["at"])):
                if order(change["at"]) <= ours:
                    status = change["status"]
            return status
    return product.get("defaultStatus", "unknown")


def same_product(name: str, product: Dict) -> bool:
    """nmap's http_server and the Apache HTTP Server of a CVE record are one product"""
    ours, theirs = (re.sub(r"[\W_]", "", n.lower()) for n in (name, product.get("product") or product.get("packageName") or ""))
    return theirs not in ("", "na") and (ours in theirs or theirs in ours)


def records_in(answer) -> Dict[str, Dict]:
    """The CVE records in an answer of the site, by number, wherever in it they are"""
    if isinstance(answer, dict) and "cveMetadata" in answer:
        return {answer["cveMetadata"].get("cveId", ""): answer}
    found = {}
    for part in answer.values() if isinstance(answer, dict) else answer if isinstance(answer, list) else []:
        found.update(records_in(part))
    return found


def cvss_of(record: Dict) -> Optional[float]:
    """The CVSS base score of a CVE record, from its author first and then from those who added to it"""
    parts = record.get("containers", {})
    for part in [parts.get("cna", {})] + parts.get("adp", []):
        for metric in part.get("metrics", []):
            for name in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                if name in metric:
                    return metric[name].get("baseScore")
    return None


class ThreatMapper:
    """nmap on a set of targets, points for each host, and the report"""

    def __init__(self, config_file: str = "threatmapper_config.json"):
        self.version = "1.0.2"
        self.config_file = config_file
        self.config = self.load_config()
        self.scan_results = {}
        self.vulnerabilities = {}
        self.threat_intel = {}
        self.cve_records = {}
        self.reports_dir = Path("reports")
        self.reports_dir.mkdir(exist_ok=True)

    def load_config(self) -> Dict:
        """Load configuration from file or create default"""
        default_config = {
            "nmap_path": "/usr/bin/nmap",
            "max_threads": 10,
            "host_timeout": "60m",
            "scan_profiles": {
                "quick": "-sS -T4 -F",
                "comprehensive": "-sS -sV -sC -A -T4 -p-",
                "stealth": STEALTH,
                "vulnerability": "-sV --script vuln"
            },
            "cve_database": CVE_SITE,
            "email_notifications": {
                "enabled": False,
                "smtp_server": "",
                "smtp_port": 587,
                "sender_email": "",
                "sender_password": "",
                "recipients": []
            },
            "risk_thresholds": {
                "critical": 9.0,
                "high": 7.0,
                "medium": 4.0,
                "low": 0.0
            }
        }

        try:
            with open(self.config_file, 'r') as f:
                config = json.load(f)
            # Merge with defaults for missing keys
            for key, value in default_config.items():
                if key not in config:
                    config[key] = value
            if config["cve_database"] == OLD_CVE_SITE:
                config["cve_database"] = CVE_SITE
            if config["scan_profiles"].get("stealth") == OLD_STEALTH:
                config["scan_profiles"]["stealth"] = STEALTH
        except FileNotFoundError:
            config = default_config
            self.save_config(config)

        return config

    def save_config(self, config: Dict):
        """Save configuration to file"""
        with open(self.config_file, 'w') as f:
            json.dump(config, f, indent=2)

    def validate_target(self, target: str) -> bool:
        """Validate scan target"""
        try:
            socket.inet_aton(target.split('/')[0])
            return True
        except socket.error:
            try:
                socket.gethostbyname(target)
                return True
            except socket.gaierror:
                return False

    def run_nmap_scan(self, target: str, scan_type: str = "quick", 
                     custom_args: str = "") -> Dict:
        """Execute nmap scan with specified parameters"""
        if not self.validate_target(target):
            raise ValueError(f"Invalid target: {target}")

        # Build nmap command
        nmap_cmd = [self.config["nmap_path"]]

        if custom_args:
            nmap_cmd.extend(custom_args.split())
        elif scan_type in self.config["scan_profiles"]:
            nmap_cmd.extend(self.config["scan_profiles"][scan_type].split())
        else:
            nmap_cmd.extend(self.config["scan_profiles"]["quick"].split())

        # nmap gives up on a host that takes too long and goes on with the others.
        # The stealth scan is slow on purpose, so it may take the time it needs.
        limit = self.config["host_timeout"]
        if limit and scan_type != "stealth" and "--host-timeout" not in nmap_cmd:
            nmap_cmd.extend(["--host-timeout", str(limit)])

        # Add output format and target
        nmap_cmd.extend(["-oX", "-", target])

        print(f"[+] Running scan: {' '.join(nmap_cmd)}")

        try:
            result = subprocess.run(nmap_cmd, capture_output=True, text=True)
            if result.returncode != 0:
                raise RuntimeError(f"Nmap scan failed: {result.stderr}")

            return self.parse_nmap_xml(result.stdout)

        except FileNotFoundError:
            raise RuntimeError(f"Nmap not found at {self.config['nmap_path']}")

    def parse_nmap_xml(self, xml_data: str) -> Dict:
        """Parse nmap XML output"""
        root = ET.fromstring(xml_data)
        scan_data = {
            "scan_info": {},
            "hosts": {},
            "runtime": {}
        }

        # Parse scan info
        scaninfo = root.find('scaninfo')
        if scaninfo is not None:
            scan_data["scan_info"] = scaninfo.attrib

        # Parse runtime info
        runstats = root.find('runstats')
        if runstats is not None:
            finished = runstats.find('finished')
            if finished is not None:
                scan_data["runtime"] = finished.attrib

        # Parse hosts
        for host in root.findall('host'):
            host_data = self.parse_host(host)
            if host_data:
                scan_data["hosts"][host_data["ip"]] = host_data

        return scan_data

    def parse_host(self, host_element) -> Dict:
        """Parse individual host from nmap XML"""
        host_data = {
            "ip": "",
            "hostname": "",
            "status": "",
            "unfinished": host_element.get('timedout') == 'true',
            "ports": {},
            "os": {},
            "scripts": {}
        }

        # Get IP address
        address = host_element.find('address')
        if address is not None:
            host_data["ip"] = address.get('addr', '')

        # Get hostname
        hostnames = host_element.find('hostnames')
        if hostnames is not None:
            hostname = hostnames.find('hostname')
            if hostname is not None:
                host_data["hostname"] = hostname.get('name', '')

        # Get status
        status = host_element.find('status')
        if status is not None:
            host_data["status"] = status.get('state', '')

        # Parse ports
        ports = host_element.find('ports')
        if ports is not None:
            for port in ports.findall('port'):
                port_data = self.parse_port(port)
                host_data["ports"][port_data["port"]] = port_data

        # Parse OS detection
        os_element = host_element.find('os')
        if os_element is not None:
            host_data["os"] = self.parse_os(os_element)

        # Parse script results
        hostscript = host_element.find('hostscript')
        if hostscript is not None:
            for script in hostscript.findall('script'):
                script_id = script.get('id', '')
                script_output = script.get('output', '')
                host_data["scripts"][script_id] = script_output

        return host_data

    def parse_port(self, port_element) -> Dict:
        """Parse port information from nmap XML"""
        port_data = {
            "port": "",
            "protocol": "",
            "state": "",
            "service": "",
            "version": "",
            "cpe": "",
            "scripts": {}
        }

        port_data["port"] = port_element.get('portid', '')
        port_data["protocol"] = port_element.get('protocol', '')

        state = port_element.find('state')
        if state is not None:
            port_data["state"] = state.get('state', '')

        service = port_element.find('service')
        if service is not None:
            port_data["service"] = service.get('name', '')
            port_data["version"] = service.get('version', '')
            # the name of the product in the CPE dictionary, which leaves out the operating system
            port_data["cpe"] = next((c.text for c in service.findall('cpe') if (c.text or "").startswith("cpe:/a:")), "")

        # Parse scripts
        for script in port_element.findall('script'):
            script_id = script.get('id', '')
            script_output = script.get('output', '')
            port_data["scripts"][script_id] = script_output

        return port_data

    def parse_os(self, os_element) -> Dict:
        """Parse OS detection information"""
        os_data = {
            "matches": [],
            "fingerprint": ""
        }

        for osmatch in os_element.findall('osmatch'):
            match_data = {
                "name": osmatch.get('name', ''),
                "accuracy": osmatch.get('accuracy', ''),
                "line": osmatch.get('line', '')
            }
            os_data["matches"].append(match_data)

        fingerprint = os_element.find('osfingerprint')
        if fingerprint is not None:
            os_data["fingerprint"] = fingerprint.get('fingerprint', '')

        return os_data

    def query_cve_database(self, cpe: str) -> List[Dict]:
        """The CVE records that name this version as affected, the highest score first.
        cpe is what nmap says of the service, such as cpe:/a:openbsd:openssh:9.6p1"""
        vendor, product, version = (cpe.split(":")[2:5] + ["", "", ""])[:3]
        if not version:
            return []

        # the site is asked once for each product, not once for each host
        if (vendor, product) not in self.cve_records:
            self.cve_records[vendor, product] = self.fetch_cve_records(vendor, product)

        found = []
        for number, record in self.cve_records[vendor, product].items():
            cna = record.get("containers", {}).get("cna", {})
            if any(same_product(product, p) and status_of(unquote(version), p) == "affected" for p in cna.get("affected", [])):
                texts = [d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")]
                found.append({"id": number, "summary": "".join(texts[:1]), "cvss": cvss_of(record)})
        return sorted(found, key=lambda c: c["cvss"] or 0, reverse=True)

    def fetch_cve_records(self, vendor: str, product: str) -> Dict[str, Dict]:
        """The CVE records the site keeps for one product. It is given the two names and nothing else"""
        records = {}
        try:
            for page in range(1, 6):
                # the site asks programs to say who they are
                response = requests.get(f"{self.config['cve_database'].rstrip('/')}/{vendor}/{product}",
                                        params={"page": page, "per_page": 100},
                                        headers={"User-Agent": f"ThreatMapper/{self.version} (+https://github.com/SiteQ8/ThreatMapper)"},
                                        timeout=30)
                if response.status_code != 200:
                    print(f"[!] The CVE site answered with status {response.status_code} about {product}")
                    break
                new = {number: r for number, r in records_in(response.json()).items() if number not in records}
                if not new:
                    break
                records.update(new)
        except Exception as e:
            print(f"[!] The CVE site did not answer about {product}: {e}")

        return records

    def calculate_risk_score(self, host_data: Dict) -> Tuple[float, str]:
        """Calculate risk score for a host"""
        base_score = 0.0
        risk_factors = []

        # Check for open ports
        open_ports = len([p for p in host_data["ports"].values() 
                         if p["state"] == "open"])
        if open_ports > 10:
            base_score += 2.0
            risk_factors.append(f"{open_ports} open ports")
        elif open_ports > 5:
            base_score += 1.0
            risk_factors.append(f"{open_ports} open ports")

        # Check for high-risk services
        high_risk_services = ["ftp", "telnet", "rlogin", "rsh", "vnc", "rdp"]
        for port_data in host_data["ports"].values():
            service = port_data["service"].lower()
            service = NMAP_NAMES.get(service, service)
            if port_data["state"] == "open" and service in high_risk_services:
                base_score += 3.0
                risk_factors.append(f"{service} on port {port_data['port']}")

        # Check for vulnerabilities in script results, those of a port and those of the whole host
        scripts = [(f"{name} on port {p['port']}", output)
                   for p in host_data["ports"].values() for name, output in p["scripts"].items()]
        for name, output in scripts + list(host_data.get("scripts", {}).items()):
            if says_vulnerable(output):
                base_score += 5.0
                risk_factors.append(name)

        # the report says where the points came from
        host_data["risk_factors"] = risk_factors

        # Determine risk level
        thresholds = self.config["risk_thresholds"]
        if base_score >= thresholds["critical"]:
            risk_level = "CRITICAL"
        elif base_score >= thresholds["high"]:
            risk_level = "HIGH"
        elif base_score >= thresholds["medium"]:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return base_score, risk_level

    def generate_report(self, scan_data: Dict, output_format: str = "json") -> str:
        """Generate scan report"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        enhanced_data = self.enhance_with_threat_intel(scan_data)

        if output_format == "json":
            filename = f"threatmapper_report_{timestamp}.json"
            filepath = self.reports_dir / filename
            with open(filepath, 'w') as f:
                json.dump(enhanced_data, f, indent=2)

        elif output_format == "csv":
            filename = f"threatmapper_report_{timestamp}.csv"
            filepath = self.reports_dir / filename
            self.generate_csv_report(enhanced_data, filepath)

        elif output_format == "html":
            filename = f"threatmapper_report_{timestamp}.html"
            filepath = self.reports_dir / filename
            self.generate_html_report(enhanced_data, filepath)

        return str(filepath)

    def enhance_with_threat_intel(self, scan_data: Dict) -> Dict:
        """Add the points of each host and what the CVE site knows of its services"""
        enhanced_data = scan_data.copy()
        enhanced_data["threat_analysis"] = {}

        for ip, host_data in scan_data["hosts"].items():
            risk_score, risk_level = self.calculate_risk_score(host_data)

            enhanced_data["hosts"][ip]["risk_score"] = risk_score
            enhanced_data["hosts"][ip]["risk_level"] = risk_level
            enhanced_data["hosts"][ip]["vulnerabilities"] = []

            # Query vulnerabilities for each service
            for port, port_data in host_data["ports"].items():
                if port_data["state"] == "open" and port_data["cpe"]:
                    cve_results = self.query_cve_database(port_data["cpe"])

                    for cve in cve_results[:5]:  # the five with the highest score
                        vuln_data = {
                            "cve_id": cve.get("id", ""),
                            "description": cve.get("summary", ""),
                            "cvss_score": cve.get("cvss", 0),
                            "port": port,
                            "service": port_data["service"],
                            "version": port_data["version"]
                        }
                        enhanced_data["hosts"][ip]["vulnerabilities"].append(vuln_data)

        return enhanced_data

    def generate_csv_report(self, data: Dict, filepath: Path):
        """Generate CSV report"""
        with open(filepath, 'w', newline='') as csvfile:
            fieldnames = ['ip', 'hostname', 'port', 'service', 'version', 
                         'state', 'risk_level', 'vulnerabilities']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()

            for ip, host_data in data["hosts"].items():
                if host_data.get("unfinished"):
                    writer.writerow({'ip': ip, 'hostname': host_data.get("hostname", ""), 'state': 'unfinished'})
                for port, port_data in host_data["ports"].items():
                    vuln_count = len(host_data.get("vulnerabilities", []))
                    writer.writerow({
                        'ip': ip,
                        'hostname': host_data.get("hostname", ""),
                        'port': port,
                        'service': port_data.get("service", ""),
                        'version': port_data.get("version", ""),
                        'state': port_data.get("state", ""),
                        'risk_level': host_data.get("risk_level", ""),
                        'vulnerabilities': vuln_count
                    })

    def generate_html_report(self, data: Dict, filepath: Path):
        """The report as a page, with the hosts in order of risk"""
        hosts = sorted(data["hosts"].items(), key=lambda h: h[1].get("risk_score", 0), reverse=True)
        level = {ip: "not known" if h.get("unfinished") else str(h.get("risk_level", "LOW")).lower() for ip, h in hosts}
        most = max([h.get("risk_score", 0) for _, h in hosts] + [self.config["risk_thresholds"]["critical"]])
        up = sum(1 for _, h in hosts if h.get("status") == "up")
        urgent = sum(1 for ip in level if level[ip] in ("critical", "high"))

        rows, details = "", ""
        for ip, h in hosts:
            points = h.get("risk_score", 0)
            nothing = "Took too long, so its ports are not known" if h.get("unfinished") else "Nothing that gives points"
            why = ", ".join(esc(f) for f in h.get("risk_factors", [])) or f'<span class="soft">{nothing}</span>'
            rows += (f'<tr class="{level[ip].replace(" ", "-")}"><td><b>{esc(ip)}</b>{esc(h.get("hostname", ""))}</td>'
                     f'<td><div class="points"><span class="bar"><i style="width: {points / most * 100:.0f}%"></i></span><b>{points:g}</b></div></td>'
                     f'<td class="level">{level[ip].capitalize()}</td><td>{why}</td></tr>')

            ports = "".join(f'<tr><td>{esc(number)}/{esc(p.get("protocol", ""))}</td><td>{esc(p.get("service", ""))}</td><td>{esc(p.get("version", ""))}</td></tr>'
                            for number, p in h.get("ports", {}).items() if p.get("state") == "open")
            table = (f"<table><thead><tr><th>Port</th><th>Service</th><th>Version</th></tr></thead><tbody>{ports}</tbody></table>"
                     if ports else '<p class="soft">nmap gave up on this host before the end.</p>' if h.get("unfinished")
                     else '<p class="soft">No open port was found.</p>')
            flaws = "".join(f'<li><b>{esc(v.get("cve_id", ""))}</b> on port {esc(v.get("port", ""))}, '
                            f'{"no CVSS score" if v.get("cvss_score") is None else "CVSS " + esc(v["cvss_score"])}: '
                            f'{esc(str(v.get("description", ""))[:160])}</li>' for v in h.get("vulnerabilities", [])[:10])
            details += (f'<div class="host"><h3>{esc(ip)} <span>{esc(h.get("hostname", ""))}</span></h3>{table}'
                        + (f"<ul>{flaws}</ul>" if flaws else "") + "</div>")

        page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network report</title>
<style>{REPORT_STYLE}</style>
</head>
<body>
<div class="page">
<header>
  <h1>Network report</h1>
  <p>{datetime.now().strftime("%d %B %Y, %H:%M").lstrip("0")}. Hosts found: {len(hosts)}, up: {up}, at high or critical risk: {urgent}.</p>
</header>
<main>
<section>
  <h2>Hosts in order of risk</h2>
  <table class="rank"><thead><tr><th>Host</th><th>Points</th><th>Level</th><th>What gave the points</th></tr></thead><tbody>{rows}</tbody></table>
</section>
<section>
  <h2>What is open on each</h2>
  {details}
</section>
</main>
<footer>ThreatMapper Pro, by Ali AlEnezi. Only for networks you own or have written permission to test.</footer>
</div>
</body>
</html>
"""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(page)

    def send_notification(self, report_path: str, scan_summary: Dict):
        """Send email notification with scan results"""
        if not self.config["email_notifications"]["enabled"]:
            return

        try:
            smtp_config = self.config["email_notifications"]

            msg = MIMEMultipart()
            msg['From'] = smtp_config["sender_email"]
            msg['To'] = ", ".join(smtp_config["recipients"])
            msg['Subject'] = "ThreatMapper Pro: the scan is finished"

            body = (f"Hosts found: {scan_summary.get('total_hosts', 0)}\n"
                    f"At critical risk: {scan_summary.get('critical_hosts', 0)}\n"
                    f"At high risk: {scan_summary.get('high_hosts', 0)}\n"
                    f"CVE numbers found: {scan_summary.get('total_vulns', 0)}\n\n"
                    f"The report is in {report_path} on the machine that ran the scan.\n")

            msg.attach(MIMEText(body, 'plain'))

            server = smtplib.SMTP(smtp_config["smtp_server"], 
                                 smtp_config["smtp_port"])
            server.starttls()
            server.login(smtp_config["sender_email"],
                         os.environ.get(MAIL_PASSWORD) or smtp_config["sender_password"])

            server.send_message(msg)
            server.quit()

            print("[+] The mail is sent")

        except Exception as e:
            print(f"[!] The mail could not be sent: {e}")

    def run_scan(self, targets: List[str], scan_type: str = "quick",
                output_format: str = "json", notify: bool = False) -> str:
        """Main scan execution method"""
        print(f"ThreatMapper Pro {self.version}")
        print("Only for networks you own or have written permission to test.\n")
        print(f"[+] Targets: {len(targets)}")

        all_results = {"hosts": {}, "scan_info": {}, "runtime": {}}

        with ThreadPoolExecutor(max_workers=self.config["max_threads"]) as executor:
            future_to_target = {
                executor.submit(self.run_nmap_scan, target, scan_type): target
                for target in targets
            }

            for future in as_completed(future_to_target):
                target = future_to_target[future]
                try:
                    result = future.result()
                    all_results["hosts"].update(result["hosts"])
                    print(f"[+] Finished {target}")
                    late = [ip for ip, h in result["hosts"].items() if h["unfinished"]]
                    if late:
                        print(f"[!] Not finished in {self.config['host_timeout']}: {', '.join(late)}")
                except Exception as e:
                    print(f"[!] {target} was not scanned: {e}")

        print("[+] Giving the points and writing the report")
        report_path = self.generate_report(all_results, output_format)

        # Calculate summary for notifications
        scan_summary = {
            'total_hosts': len(all_results["hosts"]),
            'critical_hosts': len([h for h in all_results["hosts"].values() 
                                  if h.get("risk_level") == "CRITICAL"]),
            'high_hosts': len([h for h in all_results["hosts"].values() 
                              if h.get("risk_level") == "HIGH"]),
            'total_vulns': sum(len(h.get("vulnerabilities", [])) 
                              for h in all_results["hosts"].values())
        }

        print(f"[+] Hosts found: {scan_summary['total_hosts']}, at critical risk: {scan_summary['critical_hosts']}, "
              f"at high risk: {scan_summary['high_hosts']}")

        if notify:
            self.send_notification(report_path, scan_summary)

        return report_path


def main():
    """Command line interface"""
    parser = argparse.ArgumentParser(
        description="Runs nmap, puts the hosts in order of risk and writes a report. "
                    "Use it only on networks you own or have written permission to test.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo %(prog)s -t 192.168.1.0/24 --format html
  sudo %(prog)s -t 192.168.1.10 192.168.1.20 --scan-type comprehensive
  %(prog)s --list-profiles
        """
    )

    parser.add_argument('-t', '--targets', nargs='+',
                       help='Addresses, host names or ranges such as 192.168.1.0/24')
    parser.add_argument('--scan-type', choices=['quick', 'comprehensive', 
                       'stealth', 'vulnerability'], default='quick',
                       help='The nmap options to use (default: quick)')
    parser.add_argument('--format', choices=['json', 'csv', 'html'], 
                       default='json', help='Report format (default: json)')
    parser.add_argument('--notify', action='store_true',
                       help='Send a mail when the scan is finished, with the settings of the configuration file')
    parser.add_argument('--config', default='threatmapper_config.json',
                       help='Configuration file, written with the defaults when it is not there')
    parser.add_argument('--list-profiles', action='store_true',
                       help='Show the nmap options of each scan type')
    parser.add_argument('--version', action='version', version='%(prog)s 1.0.2')

    args = parser.parse_args()
    if not args.targets and not args.list_profiles:
        parser.error("give at least one target with -t")

    try:
        scanner = ThreatMapper(args.config)

        if args.list_profiles:
            print("nmap options of each scan type:")
            for profile, command in scanner.config["scan_profiles"].items():
                print(f"  {profile}: {command}")
            return

        report_path = scanner.run_scan(
            targets=args.targets,
            scan_type=args.scan_type,
            output_format=args.format,
            notify=args.notify
        )

        print(f"[+] The report is in {report_path}")

    except KeyboardInterrupt:
        print("\n[!] Stopped")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
