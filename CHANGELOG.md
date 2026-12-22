# Changelog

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
