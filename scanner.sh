#!/bin/bash

if [ -z "$1" ]; then
    echo "============================================="
    echo "        WEB VULNERABILITY SCANNER CLI"
    echo "============================================="
    echo ""
    echo "[i] Checking and installing required dependencies..."
    pip3 install -r "$(dirname "$0")/requirements.txt" -q
    echo ""
    read -p "Enter Target URL (e.g., http://example.com): " url
    python3 "$(dirname "$0")/scanner.py" -u "$url"
    echo ""
    read -p "Press Enter to exit..."
else
    python3 "$(dirname "$0")/scanner.py" "$@"
fi
