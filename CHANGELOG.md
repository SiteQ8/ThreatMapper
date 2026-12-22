# Changelog

## 1.0.0, 26 September 2025

- Runs nmap on one or more targets at once, with four sets of options: quick, comprehensive, stealth and vulnerability.
- Gives each host points for what is open on it and a level from low to critical.
- Asks cve.circl.lu about the services that show a version.
- Writes the report as JSON, CSV or an HTML page.
- Sends a mail when the scan is finished, if it is set up.
