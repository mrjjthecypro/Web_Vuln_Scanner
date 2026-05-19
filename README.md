# Web Vulnerability Scanner CLI

A simple and robust CLI tool for identifying common web vulnerabilities, inspired by OWASP ZAP and Nikto. 
It supports scanning both Windows and Linux platforms via the command-line interface.

## Features
- **Missing Security Headers Detection**: Checks for headers like `Strict-Transport-Security`, `X-Frame-Options`, `Content-Security-Policy`, etc.
- **Cross-Site Scripting (XSS)**: Automatically extracts forms from the target URL and injects harmless payloads to test for reflection/execution.
- **SQL Injection (SQLi)**: Fuzzes both URL parameters and forms using standard SQLi payloads and analyzes responses for database error patterns.
- **Open Redirects**: Checks URL parameters by altering variables and inspecting HTTP redirect behaviors for potentially harmful domains.

## Requirements
- Python 3.x

Dependencies:
- `requests`
- `beautifulsoup4`
- `colorama`

## Setup Instructions

1. **Install dependencies:**
   Open your terminal/command prompt and run:
   ```bash
   pip install -r requirements.txt
   ```

2. **Run the Scanner:**
   Provide the target URL using the `-u` or `--url` flag:
   ```bash
   python scanner.py -u http://example.com
   ```

## Example Usage
```bash
python scanner.py -u http://testphp.vulnweb.com/login.php
```

## Disclaimer
This tool is for educational and authorized testing purposes only. Ensure you have explicit permission to test the target system. Do not use this tool on systems you do not own or have authorization to audit.

## Author
Jabasan - The Security Practitioner
