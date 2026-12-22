<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="ThreatMapper Pro">
  </picture>
</p>
<!-- /logo -->

# ThreatMapper Pro

ThreatMapper Pro runs nmap on the networks you give it, puts the hosts in order of risk, and writes a report. Each host gets points for what is open on it, and the report says where its points came from.

![A report of a made-up network, with the hosts in order of risk](media/report.png)

The network in the picture is made up. `python demo.py` writes the same report without scanning anything.

## Before you run it

**Use it only on networks you own or have written permission to test.**

- The `comprehensive` and `vulnerability` scans run nmap scripts that can upset weak devices. Keep them away from industrial and medical equipment.
- For each product whose version nmap recognises, ThreatMapper asks vulnerability.circl.lu for its CVE records. It sends the names of the vendor and the product, and neither the version nor the addresses of your hosts.

## Run it

It needs Python 3.8 or later and [nmap](https://nmap.org/download.html).

```bash
git clone https://github.com/SiteQ8/ThreatMapper.git
cd ThreatMapper
./install.sh
sudo .venv/bin/python threatmapper_pro.py -t 192.168.1.0/24 --format html
```

Put your own network in place of `192.168.1.0/24`. nmap needs root for the scans that use `-sS`. The report is saved in `reports/`.

| Option | What it is |
|---|---|
| `-t` | One or more addresses, host names or ranges, with a space between them |
| `--scan-type` | `quick`, `comprehensive`, `stealth` or `vulnerability`. Without it, `quick` |
| `--format` | `json`, `csv` or `html`. Without it, `json` |
| `--notify` | Sends a mail when the scan is finished |
| `--config` | Another configuration file |
| `--list-profiles` | Shows the nmap options of each scan type |

## The scan types

| Type | nmap options | What it is for |
|---|---|---|
| `quick` | `-sS -T4 -F` | A first look at the 100 most common ports |
| `comprehensive` | `-sS -sV -sC -A -T4 -p-` | Every port, with versions, the default scripts and the operating system |
| `stealth` | `-sS -T1 -f` | A very slow scan with split packets, to see whether your own monitoring notices it |
| `vulnerability` | `-sV --script vuln` | Versions, and the scripts of nmap that look for known flaws |

You can change the options of each in the configuration file.

## How the points are given

| What nmap finds on a host | Points |
|---|---|
| More than 5 open ports | 1 |
| More than 10 open ports | 2 in place of 1 |
| An open ftp, telnet, rlogin, rsh, vnc or rdp | 3 for each |
| An nmap script that says VULNERABLE | 5 for each |

A host is at medium risk from 4 points, high from 7 and critical from 9. The levels are in the configuration file and the points are in `calculate_risk_score`. They put the hosts in order and have nothing to do with CVSS, and the CVE records in the report add none.

## Settings

The first run writes `threatmapper_config.json` with the defaults, and [threatmapper_config_example.json](threatmapper_config_example.json) shows all of it: where nmap is, how many targets are scanned at once, the options of each scan type, the levels, and the mail server. The file is plain text, so leave `sender_password` empty and give the password of the mail account in the environment:

```bash
read -rs THREATMAPPER_MAIL_PASSWORD && export THREATMAPPER_MAIL_PASSWORD
sudo --preserve-env=THREATMAPPER_MAIL_PASSWORD \
  .venv/bin/python threatmapper_pro.py -t 192.168.1.0/24 --notify
```

## Limits

- The report shows the CVE records whose range of versions holds the one nmap read, at most five for a port. A record without a range is left out, and so is one that knows the product by another name, so an empty list proves nothing.
- A distribution can fix a flaw and keep the version number. Check the package on the host before you act on a CVE number.
- The scan of one target stops after an hour, and nothing of it is kept.

## Work on it

```bash
.venv/bin/pip install pytest
.venv/bin/python -m pytest tests
```

The tests scan nothing. [SECURITY.md](SECURITY.md) says how to report a flaw in the tool, and [CHANGELOG.md](CHANGELOG.md) what each version holds.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

ThreatMapper Pro is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The points are written in the tool as plain numbers. When a run on a real network leads to a change in them, the book gets an example of setting priorities that is closer to practice. It adds:

- An inventory of the hosts and services on the network, the step that comes before any risk assessment (chapter 5, Principles of Security Engineering and Risk)
- Four scans for readers to run on their own network, to learn which of them their monitoring notices (chapter 8, Network and Cloud Security, Residency and Sovereignty)
- Hosts ranked by points that anyone can add up, so the reader sees why one comes before another (chapter 20, Offensive Security and Assurance)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أداة بلغة بايثون تشغل nmap على شبكتك ثم ترتب أجهزتها بحسب خطرها، وتكتب أمام كل جهاز من أين جاءت نقاطه.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

نقاط الخطر مكتوبة في الأداة بأرقامها، وحين تعدل بعد تجربة على شبكة حقيقية تعطي فصل الأنظمة مثالا أقرب إلى الواقع على ترتيب الأولويات.

- جرد ما على الشبكة من أجهزة وخدمات، وهو الخطوة التي تسبق أي تقييم للمخاطر (الفصل 3، إدارة المخاطر)
- أربعة أوامر فحص يجربها القارئ على شبكته، ليعرف أيها يرصده نظام المراقبة عنده (الفصل 7، أمن الشبكات)
- ترتيب الأجهزة بنقاط معلنة، فيرى القارئ لماذا سبق جهاز غيره (الفصل 8، أمن الأنظمة ونقاط النهاية)

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT, see [LICENSE](LICENSE).
