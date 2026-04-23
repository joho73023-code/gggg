import ipaddress
import socket
import ssl
import requests
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
from bs4 import BeautifulSoup

# Disable warnings for insecure requests (common when hitting raw IPs)
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def get_domains_from_rapiddns(cidr):
    """
    Scrapes RapidDNS for passive DNS records associated with the CIDR.
    This finds domains that are not actively responding or have no PTR records.
    """
    domains_by_ip = {}
    try:
        url = f"https://rapiddns.io/s/{cidr}?full=1#result"
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            soup = BeautifulSoup(response.text, 'html.parser')
            table = soup.find('table', id='table')
            if table:
                rows = table.find_all('tr')[1:]  # Skip header
                for row in rows:
                    cols = row.find_all('td')
                    if len(cols) >= 2:
                        domain = cols[0].text.strip()
                        ip = cols[1].text.strip()
                        if ip not in domains_by_ip:
                            domains_by_ip[ip] = set()
                        domains_by_ip[ip].add(domain)
    except Exception as e:
        print(f"RapidDNS scraping error: {e}")
    return domains_by_ip

def get_domains_from_cert(ip):
    """Extracts domains from SSL SAN fields."""
    domains = set()
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((str(ip), 443), timeout=2) as sock:
            with context.wrap_socket(sock, server_hostname=str(ip)) as ssock:
                decoded_cert = ssock.getpeercert()
                if decoded_cert and 'subjectAltName' in decoded_cert:
                    for type, value in decoded_cert['subjectAltName']:
                        if type == 'DNS':
                            domains.add(value)
    except:
        pass
    return domains

def get_ptr_record(ip):
    """Standard Reverse DNS Lookup."""
    try:
        hostname, _, _ = socket.gethostbyaddr(str(ip))
        return {hostname}
    except:
        return set()

def get_domain_from_http_redirect(ip):
    """
    Connects via HTTP and follows redirects. 
    Many servers redirect the raw IP to the primary domain.
    """
    domains = set()
    protocols = ["http", "https"]
    for proto in protocols:
        try:
            url = f"{proto}://{ip}"
            response = requests.get(url, timeout=3, verify=False, allow_redirects=True)
            final_url = response.url
            hostname = urlparse(final_url).hostname
            if hostname and hostname != str(ip):
                domains.add(hostname)
        except:
            continue
    return domains

def probe_ip(ip, passive_data):
    """
    Combines DNS, SSL, HTTP Redirect, and Passive DNS data.
    """
    ip_str = str(ip)
    all_domains = set(passive_data.get(ip_str, []))
    all_domains.update(get_ptr_record(ip))
    all_domains.update(get_domains_from_cert(ip))
    all_domains.update(get_domain_from_http_redirect(ip))
    
    return all_domains

def scan_cidr_to_domains(cidr_range, output_file="domains.txt", max_workers=50):
    """Scans CIDR and saves unique domains line by line."""
    print(f"Starting advanced domain extraction for: {cidr_range}")
    
    # Phase 1: Passive Scraping
    print("Phase 1: Scraping RapidDNS...")
    passive_data = get_domains_from_rapiddns(cidr_range)
    
    # Phase 2: Active Probing
    print("Phase 2: Active probing (PTR, SSL, Redirects)...")
    print("-" * 60)
    
    try:
        network = ipaddress.ip_network(cidr_range, strict=False)
    except ValueError as e:
        print(f"Invalid CIDR: {e}")
        return

    unique_domains = set()
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = list(executor.map(lambda ip: probe_ip(ip, passive_data), network))
        for domain_set in results:
            unique_domains.update(domain_set)

    # Export to Text File
    if unique_domains:
        # Sort domains alphabetically
        sorted_domains = sorted(list(unique_domains))
        
        with open(output_file, 'w', encoding='utf-8') as f:
            for domain in sorted_domains:
                f.write(f"{domain}\n")
                print(domain) # Print to console as well

        print("-" * 60)
        print(f"Scan complete. {len(sorted_domains)} unique domains extracted.")
        print(f"Results saved to: {output_file}")
    else:
        print("No domains found in this range.")

if __name__ == "__main__":
    # Target CIDR
    target_cidr = "159.65.78.0/24" 
    scan_cidr_to_domains(target_cidr)