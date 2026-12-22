#!/bin/bash
# Makes a virtual environment beside this file and checks that nmap is there.
set -e
cd "$(dirname "$0")"

if ! command -v nmap > /dev/null; then
    echo "nmap is not installed. On Debian and Ubuntu: sudo apt install nmap"
    echo "On macOS: brew install nmap. For the rest: https://nmap.org/download.html"
    exit 1
fi

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

echo
echo "Installed. To see a report without scanning anything:"
echo "  .venv/bin/python demo.py"
