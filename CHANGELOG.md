# Changelog

## 1.0.2, 23 December 2026

- A slow host no longer costs the rest of the network. nmap gives up on it after an hour, the report names it as not finished, and the other hosts stay. Before, the whole target was dropped.
- The `stealth` scan can finish. It waits 15 seconds between two ports, so the 1000 ports it asked for took more than four hours for each host and were cut off after one. It now asks for the 100 most common and has no time limit. An older configuration file is brought up to date when it is read.

## 1.0.1, 22 December 2026

- The points of some hosts change, so do not compare a new report with an older one. RDP, rlogin and rsh give their 3 points under the names nmap has for them. A closed or filtered port gives none. NOT VULNERABLE no longer counts as a flaw, and a flaw of the whole host, such as the one smb-vuln-ms17-010 looks for, now gives its 5 points.
- The CVE records come from the present address of the CIRCL service, and only those that hold the version of the service are shown. The old address is replaced when it is read from a configuration file.
- The password of the mail account can be given in the environment, as THREATMAPPER_MAIL_PASSWORD.

## 1.0.0, 26 September 2025

- Runs nmap on one or more targets at once, with four sets of options: quick, comprehensive, stealth and vulnerability.
- Gives each host points for what is open on it and a level from low to critical.
- Asks cve.circl.lu about the services that show a version.
- Writes the report as JSON, CSV or an HTML page.
- Sends a mail when the scan is finished, if it is set up.
