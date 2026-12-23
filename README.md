# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> ThreatMapper Pro

<!-- film -->
![Ten seconds of ThreatMapper: one command on an invented network of six machines, then the report with the machines in order of risk and what gave each its points](about/flow.gif)

Which machine on the network to start with, and why.

**[How it works](https://github.3li.info/threatmapper/)** | [بالعربية](#بالعربية)
<!-- /film -->

ThreatMapper Pro runs nmap on the networks you give it, puts the hosts in order of risk, and writes a report. Each host gets points for what is open on it, and the report says where its points came from.

The network in the film is made up, and what nmap says about it was saved beforehand. `python demo.py` writes the same report without scanning anything.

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
| `stealth` | `-sS -T1 -f -F` | The same 100 ports with split packets and 15 seconds between two of them, to see whether your own monitoring notices. It takes about half an hour for each host |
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

The first run writes `threatmapper_config.json` with the defaults, and [threatmapper_config_example.json](threatmapper_config_example.json) shows all of it: where nmap is, how many targets are scanned at once, how long one host may take, the options of each scan type, the levels, and the mail server. The file is plain text, so leave `sender_password` empty and give the password of the mail account in the environment:

```bash
read -rs THREATMAPPER_MAIL_PASSWORD && export THREATMAPPER_MAIL_PASSWORD
sudo --preserve-env=THREATMAPPER_MAIL_PASSWORD \
  .venv/bin/python threatmapper_pro.py -t 192.168.1.0/24 --notify
```

## Limits

- The report shows the CVE records whose range of versions holds the one nmap read, at most five for a port. A record without a range is left out, and so is one that knows the product by another name, so an empty list proves nothing.
- A distribution can fix a flaw and keep the version number. Check the package on the host before you act on a CVE number.
- nmap gives up on a host that takes more than an hour, and the report says so. The others stay in it. `host_timeout` in the configuration file sets another limit, and the `stealth` scan has none.

## Work on it

```bash
.venv/bin/pip install pytest
.venv/bin/python -m pytest tests
```

The tests scan nothing. [SECURITY.md](SECURITY.md) says how to report a flaw in the tool, and [CHANGELOG.md](CHANGELOG.md) what each version holds.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 20 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), is about turning findings into fixes, and the first thing to settle there is their order. This is a small example of one that anyone can add up. The four scans go with Chapter 8, for finding out which of them your own monitoring notices.

ThreatMapper Pro is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
أي جهاز في الشبكة تبدأ به، ولماذا.

**[شرحها](https://github.3li.info/threatmapper/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

يقول فصل أمن الشبكات في كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) إن كل بروتوكول قديم ما زال يعمل ثغرة، ويذكر telnet وftp بالاسم، وهذه الأداة تريك على أي أجهزتك بقيا، أما ترتيبها بنقاط يجمعها أي قارئ فمثال على ترتيب الأولويات في الفصل الثامن.

&rlm;ThreatMapper Pro من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT, see [LICENSE](LICENSE).
