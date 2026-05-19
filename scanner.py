import argparse
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from colorama import init, Fore, Style
import sys
import urllib3
import time

# Disable insecure request warnings for sites with bad SSL
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

init(autoreset=True)

class WebVulnScanner:
    def __init__(self, target_url, max_depth=2):
        self.target_url = target_url
        self.max_depth = max_depth
        self.session = requests.Session()
        # Common User-Agent to prevent basic blocks
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
        })
        self.vulnerabilities = []
        self.visited_links = set()
        self.forms_tested = set()
        self.timeout = 7

    def print_info(self, msg):
        print(f"{Fore.BLUE}[*] {msg}")

    def print_success(self, msg):
        print(f"{Fore.GREEN}[+] {msg}")

    def print_warning(self, msg):
        print(f"{Fore.YELLOW}[!] {msg}")

    def print_danger(self, msg):
        print(f"{Fore.RED}[-] {msg}")

    def request(self, url, method="get", data=None, params=None, allow_redirects=True):
        """Wrapper for requests to handle timeouts and SSL errors natively."""
        try:
            if method == "get":
                return self.session.get(url, params=params, verify=False, timeout=self.timeout, allow_redirects=allow_redirects)
            elif method == "post":
                return self.session.post(url, data=data, verify=False, timeout=self.timeout, allow_redirects=allow_redirects)
            elif method == "head":
                return self.session.head(url, verify=False, timeout=self.timeout, allow_redirects=allow_redirects)
        except requests.exceptions.RequestException as e:
            return None

    def crawl(self):
        """Crawl the website to find all internal links up to max_depth."""
        self.print_info(f"Crawling {self.target_url} (Depth: {self.max_depth})...")
        urls_to_visit = [(self.target_url, 0)]
        target_domain = urlparse(self.target_url).netloc

        while urls_to_visit:
            current_url, depth = urls_to_visit.pop(0)
            
            if current_url in self.visited_links or depth > self.max_depth:
                continue
                
            self.visited_links.add(current_url)
            
            res = self.request(current_url)
            if not res or 'text/html' not in res.headers.get('Content-Type', ''):
                continue
                
            soup = BeautifulSoup(res.content, "html.parser")
            
            # Find all links
            for anchor in soup.find_all("a", href=True):
                href = anchor.get("href")
                full_url = urljoin(current_url, href)
                parsed_full = urlparse(full_url)
                
                # Only crawl internal links and ignore fragments
                clean_url = full_url.split('#')[0]
                if parsed_full.netloc == target_domain and clean_url not in self.visited_links:
                    urls_to_visit.append((clean_url, depth + 1))
                    
        self.print_success(f"Crawling finished. Found {len(self.visited_links)} internal pages.")

    def scan_sensitive_files(self):
        """Check for common exposed sensitive files and directories."""
        self.print_info("Scanning for exposed sensitive files...")
        sensitive_paths = [
            "/.env", "/.git/config", "/robots.txt", "/backup.zip", 
            "/config.php", "/wp-config.php.bak", "/.htaccess", "/server-status"
        ]
        
        base_url = f"{urlparse(self.target_url).scheme}://{urlparse(self.target_url).netloc}"
        
        for path in sensitive_paths:
            test_url = urljoin(base_url, path)
            res = self.request(test_url)
            if res and res.status_code == 200:
                # Prevent false positives from custom 404 pages returning 200 OK
                if "404" not in res.text and "not found" not in res.text.lower():
                    self.print_danger(f"Exposed Sensitive File Found: {test_url}")
                    self.vulnerabilities.append({
                        "type": "Exposed Sensitive File",
                        "url": test_url,
                        "details": f"File {path} is publicly accessible."
                    })

    def get_all_forms(self, url):
        """Extract all forms from the HTML content."""
        res = self.request(url)
        if not res:
            return []
        soup = BeautifulSoup(res.content, "html.parser")
        return soup.find_all("form")

    def form_details(self, form):
        details = {}
        action = form.attrs.get("action", "").lower()
        method = form.attrs.get("method", "get").lower()
        inputs = []
        for input_tag in form.find_all("input"):
            input_type = input_tag.attrs.get("type", "text")
            input_name = input_tag.attrs.get("name")
            input_value = input_tag.attrs.get("value", "")
            inputs.append({"type": input_type, "name": input_name, "value": input_value})
        
        details["action"] = action
        details["method"] = method
        details["inputs"] = inputs
        return details

    def scan_security_headers(self):
        self.print_info(f"Scanning for missing security headers at base URL")
        res = self.request(self.target_url, method="head")
        if not res:
             self.print_danger("Could not reach target to check headers.")
             return

        headers = res.headers
        security_headers = [
            'Strict-Transport-Security',
            'X-Frame-Options',
            'X-Content-Type-Options',
            'Content-Security-Policy'
        ]
        
        missing_headers = [h for h in security_headers if h not in headers]
        if missing_headers:
            self.print_warning(f"Missing Security Headers: {', '.join(missing_headers)}")
            self.vulnerabilities.append({
                "type": "Missing Security Headers",
                "url": self.target_url,
                "details": missing_headers
            })

    def scan_xss(self):
        self.print_info("Scanning for Cross-Site Scripting (XSS) across crawled pages...")
        # Complex payloads covering different contexts
        xss_payloads = [
            "<script>alert('XSS1')</script>",
            "\"><script>alert('XSS2')</script>",
            "javascript:alert('XSS3')",
            "<img src=x onerror=alert('XSS4')>"
        ]
        
        is_vulnerable = False

        for url in self.visited_links:
            forms = self.get_all_forms(url)
            for form in forms:
                details = self.form_details(form)
                target_url = urljoin(url, details["action"])
                
                # Create a unique signature for the form so we don't test identical forms repeatedly
                form_sig = f"{target_url}:{details['method']}:{str([i.get('name') for i in details['inputs']])}"
                if form_sig in self.forms_tested:
                    continue
                self.forms_tested.add(form_sig)
                
                for payload in xss_payloads:
                    data = {}
                    for input_tag in details["inputs"]:
                        if input_tag["type"] in ["text", "search", "url", "email", "password", "hidden"]:
                            input_tag["value"] = payload
                        input_name = input_tag.get("name")
                        if input_name:
                            data[input_name] = input_tag["value"]
                    
                    res = self.request(target_url, method=details["method"], data=data if details["method"]=="post" else None, params=data if details["method"]=="get" else None)
                    
                    if res and payload in res.content.decode(errors='ignore'):
                        self.print_danger(f"XSS Vulnerability found in form at {target_url}")
                        self.vulnerabilities.append({
                            "type": "Cross-Site Scripting (XSS)",
                            "url": target_url,
                            "details": f"Payload: {payload} | Form Inputs: {[i.get('name') for i in details['inputs']]}"
                        })
                        is_vulnerable = True
                        break # Stop testing this form if vulnerable

        if not is_vulnerable:
            self.print_success("No XSS vulnerabilities found in crawled forms.")

    def scan_sqli(self):
        self.print_info("Scanning for SQL Injection (SQLi)...")
        # Expanded SQLi payloads for Error-Based, Union-Based, and Auth Bypass
        sqli_payloads = [
            "'", "\"", "''", "\"\"", "' OR '1'='1", "' OR 1=1 -- -",
            "\" OR \"1\"=\"1", "admin' --", "' UNION SELECT null, null --"
        ]
        
        errors = [
            "you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark",
            "quoted string not properly terminated", "pg_query()", "sqlite/jdbcdriver",
            "sql syntax error", "microsoft ole db provider for sql server", "ora-01756"
        ]

        is_vulnerable = False

        # 1. Test URL Parameters for all visited links
        for url in self.visited_links:
            parsed = urlparse(url)
            if parsed.query:
                for payload in sqli_payloads:
                    test_url = f"{url}{payload}"
                    res = self.request(test_url)
                    if res:
                        for error in errors:
                            if error in res.content.decode(errors='ignore').lower():
                                self.print_danger(f"SQLi Vulnerability found in URL parameter: {test_url}")
                                self.vulnerabilities.append({
                                    "type": "SQL Injection",
                                    "url": test_url,
                                    "details": f"URL Parameter Payload: {payload}"
                                })
                                is_vulnerable = True
                                break

        # 2. Test Forms
        self.forms_tested.clear() # Reset forms tested for SQLi
        for url in self.visited_links:
            forms = self.get_all_forms(url)
            for form in forms:
                details = self.form_details(form)
                target_url = urljoin(url, details["action"])
                
                for payload in sqli_payloads:
                    data = {}
                    for input_tag in details["inputs"]:
                        if input_tag["type"] in ["text", "password", "hidden"]:
                            input_tag["value"] = payload
                        input_name = input_tag.get("name")
                        if input_name:
                            data[input_name] = input_tag["value"]
                    
                    res = self.request(target_url, method=details["method"], data=data if details["method"]=="post" else None, params=data if details["method"]=="get" else None)
                    
                    if res:
                        for error in errors:
                            if error in res.content.decode(errors='ignore').lower():
                                self.print_danger(f"SQLi Vulnerability found in form at {target_url}")
                                self.vulnerabilities.append({
                                    "type": "SQL Injection",
                                    "url": target_url,
                                    "details": f"Form Payload: {payload}"
                                })
                                is_vulnerable = True
                                break
                    if is_vulnerable: break

        if not is_vulnerable:
             self.print_success("No SQLi vulnerabilities found in URL parameters or forms.")

    def scan_open_redirect(self):
        self.print_info("Scanning for Open Redirects in URL parameters...")
        redirect_payloads = ["http://evil.com", "//evil.com", "https://evil.com"]
        is_vulnerable = False
        
        for url in self.visited_links:
            parsed = urlparse(url)
            if not parsed.query:
                continue

            query_params = parsed.query.split("&")
            
            for payload in redirect_payloads:
                for i in range(len(query_params)):
                    param_parts = query_params[i].split("=")
                    if len(param_parts) == 2:
                        test_query = parsed.query.replace(f"{param_parts[0]}={param_parts[1]}", f"{param_parts[0]}={payload}")
                        test_url = url.replace(parsed.query, test_query)
                        
                        res = self.request(test_url, allow_redirects=False)
                        if res and res.status_code in [301, 302, 303, 307, 308]:
                            location = res.headers.get("Location", "")
                            if location and "evil.com" in location:
                                self.print_danger(f"Open Redirect Vulnerability found at {test_url}")
                                self.vulnerabilities.append({
                                    "type": "Open Redirect",
                                    "url": test_url,
                                    "details": f"Parameter: {param_parts[0]}, Target: {location}"
                                })
                                is_vulnerable = True
                                
        if not is_vulnerable:
             self.print_success("No Open Redirect vulnerabilities found.")

    def generate_report(self):
        """Print a summary report of findings."""
        self.print_info("\n" + "="*50)
        self.print_info("ADVANCED SCAN SUMMARY REPORT")
        self.print_info("="*50)
        if not self.vulnerabilities:
            self.print_success("Great news! No vulnerabilities were found.")
        else:
            self.print_warning(f"Found {len(self.vulnerabilities)} potential vulnerabilities/issues.")
            for i, vuln in enumerate(self.vulnerabilities, 1):
                self.print_danger(f"\n[{i}] {vuln['type']}")
                print(f"    URL: {vuln['url']}")
                print(f"    Details: {vuln['details']}")
        print("\n")

    def run(self):
        """Execute all scans."""
        self.print_info(f"Starting ADVANCED scan on target: {self.target_url}\n")
        time.sleep(1)
        
        # 1. Crawl the website
        self.crawl()
        print("-" * 50)
        
        # 2. Check Security Headers
        self.scan_security_headers()
        print("-" * 50)
        
        # 3. Check for exposed sensitive files
        self.scan_sensitive_files()
        print("-" * 50)
        
        # 4. Scan for XSS
        self.scan_xss()
        print("-" * 50)
        
        # 5. Scan for SQLi
        self.scan_sqli()
        print("-" * 50)
        
        # 6. Scan for Open Redirects
        self.scan_open_redirect()
        
        # Report
        self.generate_report()


if __name__ == "__main__":
    # Banner
    print(Fore.CYAN + Style.BRIGHT + """
    =============================================
      ADVANCED WEB VULNERABILITY SCANNER CLI
             (Crawler & SSL Bypass)
    =============================================
    """ + Style.RESET_ALL)
    print(Fore.YELLOW + "Created By Mr.Jabasan Junaid -The Security Practitioner...\n" + Style.RESET_ALL)

    parser = argparse.ArgumentParser(description="Advanced Web Vulnerability Scanner")
    parser.add_argument("-u", "--url", help="Target URL to scan (e.g., http://example.com)", required=False)
    parser.add_argument("-d", "--depth", help="Crawling depth (default: 2)", type=int, default=2)
    args = parser.parse_args()

    while True:
        target = args.url
        if not target:
            try:
                target = input(Fore.BLUE + "[?] Enter Target URL to scan (e.g., http://example.com): " + Style.RESET_ALL).strip()
            except KeyboardInterrupt:
                print(Fore.RED + "\n[-] Exiting... Have a secure day!" + Style.RESET_ALL)
                sys.exit(0)
        
        if not target:
            continue
            
        if not target.startswith("http://") and not target.startswith("https://"):
             print(Fore.RED + "[!] Invalid URL format. Please include http:// or https://")
             args.url = None
             continue

        scanner = WebVulnScanner(target, max_depth=args.depth)
        try:
            scanner.run()
        except KeyboardInterrupt:
            print(Fore.RED + "\n[-] Scan interrupted by user." + Style.RESET_ALL)

        print(Fore.YELLOW + "\n" + "="*50)
        print("Created By Mr.Jabasan Junaid -The Security Practitioner...")
        print("="*50 + Style.RESET_ALL)

        try:
            input(Fore.GREEN + "\n[?] Do you want to run another task or close? (Press Enter to run another task, Ctrl+C to close): " + Style.RESET_ALL)
            args.url = None
        except KeyboardInterrupt:
            print(Fore.RED + "\n[-] Exiting... Have a secure day!" + Style.RESET_ALL)
            sys.exit(0)
