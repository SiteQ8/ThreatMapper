"""Tests that scan nothing and contact nothing."""

import csv
import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import demo  # noqa: E402
import threatmapper_pro  # noqa: E402


@pytest.fixture
def mapper(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return threatmapper_pro.ThreatMapper()


def test_the_nmap_result_is_read(mapper):
    hosts = mapper.parse_nmap_xml(demo.NMAP_XML)['hosts']
    assert len(hosts) == 6
    assert hosts['192.168.1.20']['hostname'] == 'files.lab.example'
    assert hosts['192.168.1.20']['ports']['21']['version'] == '3.0.5'


@pytest.mark.parametrize('address, points, level', [
    ('192.168.1.30', 11, 'CRITICAL'),   # telnet 3, vnc 3, a flaw nmap confirms 5
    ('192.168.1.60', 7, 'HIGH'),        # ftp 3, telnet 3, six open ports 1
    ('192.168.1.20', 6, 'MEDIUM'),
    ('192.168.1.40', 4, 'MEDIUM'),
    ('192.168.1.10', 0, 'LOW'),
])
def test_the_points_of_a_host(mapper, address, points, level):
    host = demo.results(mapper)['hosts'][address]
    assert (host['risk_score'], host['risk_level']) == (points, level)
    assert bool(host['risk_factors']) == (points > 0)


def points(mapper, *ports, host_script=''):
    """The points of one host. A port is (number, name nmap gives it, state, name of a script, what it said)"""
    lines = ''.join(f'<port protocol="tcp" portid="{number}"><state state="{state}"/><service name="{service}"/>'
                    + ''.join(f'<script id="{name}" output="{said}"/>' for name, said in [script] if name) + '</port>'
                    for number, service, state, *script in [(*p, '', '') if len(p) == 3 else p for p in ports])
    xml = f'<nmaprun><host><address addr="192.168.1.9"/><ports>{lines}</ports>{host_script}</host></nmaprun>'
    host = mapper.parse_nmap_xml(xml)['hosts']['192.168.1.9']
    return mapper.calculate_risk_score(host)[0], host['risk_factors']


@pytest.mark.parametrize('script, said, given', [
    ('http-vuln-cve2017-5638', 'State: VULNERABLE', 5),
    ('http-vuln-cve2017-5638', 'State: LIKELY VULNERABLE', 5),
    ('http-vuln-cve2017-5638', 'NOT VULNERABLE: State: NOT VULNERABLE', 0),
    ('http-vuln-cve2017-5638', 'The host does not appear to be vulnerable', 0),
    ('http-vuln-cve2017-5638', 'State: NOT VULNERABLE, then State: VULNERABLE (Exploitable)', 5),
    ('ssl-poodle', 'State: VULNERABLE', 5),
    ('http-title', 'Welcome', 0),
])
def test_only_a_flaw_gives_points(mapper, script, said, given):
    assert points(mapper, (443, 'https', 'open', script, said))[0] == given


def test_a_flaw_of_the_whole_host_gives_points(mapper):
    script = '<hostscript><script id="smb-vuln-ms17-010" output="State: VULNERABLE"/></hostscript>'
    assert points(mapper, (445, 'microsoft-ds', 'open'), host_script=script) == (5, ['smb-vuln-ms17-010'])


def test_the_names_nmap_gives_are_known(mapper):
    found = points(mapper, (3389, 'ms-wbt-server', 'open'), (513, 'login', 'open'), (514, 'shell', 'open'))
    assert found == (9, ['rdp on port 3389', 'rlogin on port 513', 'rsh on port 514'])


def test_a_port_that_is_not_open_gives_no_points(mapper):
    assert points(mapper, (23, 'telnet', 'closed'), (21, 'ftp', 'filtered')) == (0, [])


def record(number, score=None, **product):
    """A CVE record in the format of the CVE programme"""
    metrics = [{'cvssV3_1': {'baseScore': score}}] if score else []
    return [number.lower(), {'cveMetadata': {'cveId': number}, 'containers': {'cna': {
        'affected': [product], 'metrics': metrics, 'descriptions': [{'lang': 'en', 'value': 'What is wrong'}]}}}]


def test_the_cve_records_are_those_of_the_version(mapper, monkeypatch):
    until = {'version': '8.5p1', 'lessThanOrEqual': '9.7p1', 'status': 'affected', 'versionType': 'custom'}
    fixed = {'version': '0', 'lessThan': '9.3p2', 'status': 'affected', 'versionType': 'custom'}
    pages = [{'cvelistv5': [
        record('CVE-2099-0001', 5.3, product='OpenSSH', versions=[until]),
        record('CVE-2099-0002', 9.8, product='OpenSSH', versions=[fixed]),
        record('CVE-2099-0003', 8.1, packageName='openssh', versions=[until]),
        record('CVE-2099-0004', 10.0, product='Another product', versions=[until]),
        record('CVE-2099-0005', product='OpenSSH', versions=[{'version': 'before 9.6p1', 'status': 'affected'}]),
    ], 'nvd': [['cve-2099-0006', {'cve': {'id': 'CVE-2099-0006'}}]]}, {}]
    asked = []

    def get(url, params, **options):
        asked.append((url, params['page']))
        return SimpleNamespace(status_code=200, json=lambda: pages[params['page'] - 1])
    monkeypatch.setattr(threatmapper_pro.requests, 'get', get)

    found = mapper.query_cve_database('cpe:/a:openbsd:openssh:9.6p1')
    assert [(c['id'], c['cvss']) for c in found] == [('CVE-2099-0003', 8.1), ('CVE-2099-0001', 5.3)]
    # another version of the same product is not asked about again, and no version is ever sent
    assert len(mapper.query_cve_database('cpe:/a:openbsd:openssh:9.1p1')) == 3
    site = 'https://vulnerability.circl.lu/api/vulnerability/search/openbsd/openssh'
    assert asked == [(site, 1), (site, 2)]
    assert mapper.query_cve_database('cpe:/a:openbsd:openssh') == mapper.query_cve_database('') == []


@pytest.mark.parametrize('version, expected', [
    ('1.9', 'unaffected'), ('1.10', 'affected'), ('1.10.4', 'affected'), ('1.12', 'unaffected'), ('2.0.0', 'affected'), ('3', 'unknown'),
])
def test_the_status_of_a_version(version, expected):
    product = {'versions': [
        {'version': '0', 'lessThan': '1.10', 'status': 'unaffected', 'versionType': 'semver'},
        {'version': '1.10', 'lessThan': '1.*', 'status': 'affected', 'changes': [{'at': '1.12', 'status': 'unaffected'}]},
        {'version': '2.0', 'status': 'affected'},
    ]}
    assert threatmapper_pro.status_of(version, product) == expected


def test_the_product_nmap_recognises_is_read(mapper):
    xml = ('<nmaprun><host><address addr="192.168.1.9"/><ports><port protocol="tcp" portid="22"><state state="open"/>'
           '<service name="ssh" version="9.6p1"><cpe>cpe:/o:linux:linux_kernel</cpe><cpe>cpe:/a:openbsd:openssh:9.6p1</cpe></service>'
           '</port></ports></host></nmaprun>')
    assert mapper.parse_nmap_xml(xml)['hosts']['192.168.1.9']['ports']['22']['cpe'] == 'cpe:/a:openbsd:openssh:9.6p1'


def test_the_old_address_of_the_cve_site_is_replaced(tmp_path):
    old = tmp_path / 'old.json'
    old.write_text(json.dumps({'cve_database': 'https://cve.circl.lu/api/cve/'}))
    assert threatmapper_pro.ThreatMapper(str(old)).config['cve_database'] == threatmapper_pro.CVE_SITE


@pytest.mark.parametrize('variable, used', [('from the environment', 'from the environment'), (None, 'from the file')])
def test_the_mail_password_can_stay_out_of_the_file(mapper, monkeypatch, variable, used):
    seen = []
    server = SimpleNamespace(starttls=lambda: None, login=lambda *a: seen.append(a), send_message=lambda m: None, quit=lambda: None)
    monkeypatch.setattr(threatmapper_pro.smtplib, 'SMTP', lambda *a: server)
    monkeypatch.delenv('THREATMAPPER_MAIL_PASSWORD', raising=False)
    if variable:
        monkeypatch.setenv('THREATMAPPER_MAIL_PASSWORD', variable)
    mapper.config['email_notifications'].update(enabled=True, sender_email='scanner@bank.example', sender_password='from the file')
    mapper.send_notification('reports/x.html', {})
    assert seen == [('scanner@bank.example', used)]


def test_the_page_puts_the_riskiest_host_first(mapper, tmp_path):
    mapper.generate_html_report(demo.results(mapper), tmp_path / 'page.html')
    page = (tmp_path / 'page.html').read_text(encoding='utf-8')
    order = [page.index(f'<b>192.168.1.{n}</b>') for n in (30, 60, 20, 40)]
    assert order == sorted(order)
    assert 'http-vuln-cve2017-5638 on port 8080' in page


def test_what_a_host_answers_is_printed_as_text(mapper, tmp_path):
    data = demo.results(mapper)
    data['hosts']['192.168.1.10']['ports']['80']['version'] = '<script>alert(1)</script>'
    mapper.generate_html_report(data, tmp_path / 'page.html')
    page = (tmp_path / 'page.html').read_text(encoding='utf-8')
    assert '<script>' not in page and '&lt;script&gt;' in page


def test_the_csv_has_a_line_for_each_port(mapper, tmp_path):
    mapper.generate_csv_report(demo.results(mapper), tmp_path / 'ports.csv')
    with open(tmp_path / 'ports.csv', encoding='utf-8') as f:
        assert len(list(csv.DictReader(f))) == 23


def test_the_profiles_can_be_listed_with_no_target(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, 'argv', ['threatmapper_pro.py', '--list-profiles'])
    threatmapper_pro.main()
    assert 'quick: -sS -T4 -F' in capsys.readouterr().out


@pytest.mark.parametrize('scan_type, limited', [('quick', True), ('comprehensive', True), ('vulnerability', True), ('stealth', False)])
def test_nmap_gives_up_on_a_slow_host_but_not_in_the_slow_scan(mapper, monkeypatch, scan_type, limited):
    seen = []
    monkeypatch.setattr(threatmapper_pro.subprocess, 'run',
                        lambda command, **rest: seen.extend(command) or SimpleNamespace(returncode=0, stdout='<nmaprun/>', stderr=''))
    mapper.run_nmap_scan('192.168.1.10', scan_type)
    assert ('--host-timeout' in seen) == limited
    assert not limited or seen[seen.index('--host-timeout') + 1] == '60m'


def test_a_host_that_took_too_long_is_not_called_safe(mapper, tmp_path):
    slow = '<host timedout="true"><status state="up"/><address addr="192.168.1.99" addrtype="ipv4"/></host>'
    data = mapper.parse_nmap_xml(demo.NMAP_XML.replace('</nmaprun>', slow + '</nmaprun>'))
    for h in data['hosts'].values():
        h['risk_score'], h['risk_level'] = mapper.calculate_risk_score(h)
    assert [ip for ip, h in data['hosts'].items() if h['unfinished']] == ['192.168.1.99']
    mapper.generate_html_report(data, tmp_path / 'page.html')
    page = (tmp_path / 'page.html').read_text(encoding='utf-8')
    assert 'Took too long' in page and 'Not known' in page
    mapper.generate_csv_report(data, tmp_path / 'ports.csv')
    with open(tmp_path / 'ports.csv', encoding='utf-8') as f:
        assert [r['state'] for r in csv.DictReader(f) if r['ip'] == '192.168.1.99'] == ['unfinished']


def test_the_old_slow_scan_is_replaced(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    old = tmp_path / 'old.json'
    old.write_text(json.dumps({'scan_profiles': {'quick': '-sS -T4 -F', 'stealth': '-sS -T1 -f'}}), encoding='utf-8')
    assert threatmapper_pro.ThreatMapper(str(old)).config['scan_profiles']['stealth'] == '-sS -T1 -f -F'
