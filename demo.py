#!/usr/bin/env python3
"""Writes the report of a made-up network, from an nmap result kept in this file. It scans nothing."""

from pathlib import Path

from threatmapper_pro import ThreatMapper


def host(address, name, *ports):
    """One host the way nmap writes it. A port is (number, service, version), and a script adds its name and what it said"""
    lines = []
    for number, service, version, *script in ports:
        extra = f'<script id="{script[0]}" output="{script[1]}"/>' if script else ''
        lines.append(f'<port protocol="tcp" portid="{number}"><state state="open"/>'
                     f'<service name="{service}" version="{version}"/>{extra}</port>')
    return (f'<host><status state="up"/><address addr="{address}" addrtype="ipv4"/>'
            f'<hostnames><hostname name="{name}"/></hostnames><ports>{"".join(lines)}</ports></host>')


NMAP_XML = '<nmaprun>' + ''.join([
    host('192.168.1.10', 'web.lab.example', (22, 'ssh', '9.6p1'), (80, 'http', '1.24.0'), (443, 'https', '1.24.0')),
    host('192.168.1.20', 'files.lab.example', (21, 'ftp', '3.0.5'), (22, 'ssh', '8.9p1'), (23, 'telnet', '')),
    host('192.168.1.30', 'old-app.lab.example', (23, 'telnet', ''), (5900, 'vnc', ''),
         (8080, 'http', '8.5.14', 'http-vuln-cve2017-5638', 'State: VULNERABLE')),
    host('192.168.1.40', 'printer.lab.example', (21, 'ftp', ''), (80, 'http', ''), (443, 'https', ''), (515, 'printer', ''),
         (631, 'ipp', '2.1'), (9100, 'jetdirect', '')),
    host('192.168.1.50', 'desk-7.lab.example', (135, 'msrpc', ''), (445, 'microsoft-ds', '')),
    host('192.168.1.60', 'camera.lab.example', (21, 'ftp', ''), (23, 'telnet', ''), (80, 'http', ''), (443, 'https', ''),
         (554, 'rtsp', ''), (8000, 'http-alt', '')),
]) + '</nmaprun>'


def results(mapper):
    """The hosts with their points. A real run also asks the CVE site about each service"""
    data = mapper.parse_nmap_xml(NMAP_XML)
    for h in data['hosts'].values():
        h['risk_score'], h['risk_level'] = mapper.calculate_risk_score(h)
        h['vulnerabilities'] = []
    return data


def main():
    mapper = ThreatMapper()
    path = Path('reports') / 'sample.html'
    mapper.generate_html_report(results(mapper), path)
    print(f'The report of a made-up network is in {path}')


if __name__ == '__main__':
    main()
