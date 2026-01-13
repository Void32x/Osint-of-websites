import socket
import requests
import urllib3
import concurrent.futures
import subprocess
import ssl
import sys
from urllib.parse import urljoin
import nmap

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def get_ip_info(domain):
    try:
        ip = socket.gethostbyname(domain)
        print(f"IP: {ip}")
        return ip
    except:
        print("[ERRO] Não foi possível obter IP")
        return None

def whois_info(domain):
    try:
        res = subprocess.run(['whois', domain], capture_output=True, text=True)
        lines = res.stdout.splitlines()
        for line in lines:
            if line.strip() != '':
                print(line)
    except:
        print("[ERRO] Não foi possível obter WHOIS")

def nslookup_info(domain):
    try:
        res = subprocess.run(['nslookup', domain], capture_output=True, text=True)
        lines = res.stdout.splitlines()
        for line in lines:
            if line.strip() != '':
                print(line)
    except:
        print("[ERRO] Não foi possível obter NSLOOKUP")

def dig_info(domain):
    try:
        res = subprocess.run(['dig', domain], capture_output=True, text=True)
        lines = res.stdout.splitlines()
        for line in lines:
            if line.strip() != '':
                print(line)
    except:
        print("[ERRO] Não foi possível obter DIG")

def check_http(domain):
    for scheme in ['http://','https://']:
        url = scheme + domain
        try:
            r = requests.get(url, timeout=10, verify=False)
            print(f"[{url}] Status: {r.status_code}")
            headers = r.headers
            if 'X-Frame-Options' not in headers:
                print("Vulnerabilidade HTTP: X-Frame-Options ausente")
            if 'Content-Security-Policy' not in headers:
                print("Vulnerabilidade HTTP: CSP ausente")
            if headers.get('Access-Control-Allow-Origin', None):
                print(f"CORS: {headers['Access-Control-Allow-Origin']}")
            if r.cookies:
                print("Cookies encontrados:")
                for k,v in r.cookies.items():
                    print(f"  {k} = {v}")
            print("Headers detalhados:")
            for k,v in headers.items():
                print(f"  {k}: {v}")
            test_lfi(url)
            test_xss(url)
            test_command_injection(url)
            check_ssl(url)
        except:
            print(f"[ERRO] Não foi possível acessar {url}")

def test_lfi(url):
    payloads = ["../../../../etc/passwd","../etc/passwd"]
    for p in payloads:
        r = requests.get(urljoin(url, p), verify=False, timeout=5)
        if "root:" in r.text:
            print(f"Vulnerabilidade LFI detectada com payload: {p}")

def test_xss(url):
    payload = "<script>alert(1)</script>"
    r = requests.get(urljoin(url, "?q="+payload), verify=False, timeout=5)
    if payload in r.text:
        print(f"Vulnerabilidade XSS detectada com payload: {payload}")

def test_command_injection(url):
    payload = ";id"
    r = requests.get(urljoin(url, "?cmd="+payload), verify=False, timeout=5)
    if "uid=" in r.text:
        print(f"Vulnerabilidade de Command Injection detectada com payload: {payload}")

def check_ssl(url):
    hostname = url.replace("https://","").replace("http://","").split('/')[0]
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443)) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                print("SSL Info:")
                for k,v in cert.items():
                    print(f"  {k}: {v}")
    except:
        pass

def check_robots(domain):
    try:
        r = requests.get(f"http://{domain}/robots.txt", timeout=5)
        if r.status_code == 200:
            print("robots.txt encontrado:")
            print(r.text)
        r = requests.get(f"http://{domain}/sitemap.xml", timeout=5)
        if r.status_code == 200:
            print("sitemap.xml encontrado")
    except:
        pass

def scan_port(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        if s.connect_ex((ip, port)) == 0:
            return port
    except:
        return None
    finally:
        s.close()
    return None


def scan_ports(ip, start=1, end=60000, threads=1000):
    print(f"Escaneando portas de {start} a {end} (aguarde)...")
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(scan_port, ip, port) for port in range(start, end+1)]
        for f in concurrent.futures.as_completed(futures):
            p = f.result()
            if p:
                open_ports.append(p)
    print(f"Portas abertas: {sorted(open_ports)}")
    return sorted(open_ports)

def check_subdomain_takeover(domain):
    common_subs = ['www','dev','test','staging','mail']
    for sub in common_subs:
        url = f"{sub}.{domain}"
        try:
            r = requests.get(f"http://{url}", timeout=5)
            if r.status_code in [404, 403]:
                continue
            if 'NoSuchBucket' in r.text or "GitHub Pages" in r.text:
                print(f"Possível subdomain takeover detectado: {url}")
        except:
            pass


def nmap_scripts_by_category(ip, ports, categories="default,vuln"):
    try:
        nm = nmap.PortScanner()
        ports_str = ','.join(str(p) for p in ports)
        print(f"\nExecutando scripts NSE ({categories}) em {ip} nas portas abertas ({ports_str})...")
        nm.scan(ip, ports=ports_str, arguments=f'--script {categories}')
        for host in nm.all_hosts():
            print(f"\nHost: {host}")
            for proto in nm[host].all_protocols():
                print(f"Protocolo: {proto}")
                lport = nm[host][proto].keys()
                for port in lport:
                    state = nm[host][proto][port]['state']
                    print(f"Porta {port}: {state}")
                    script_output = nm[host][proto][port].get('script', {})
                    if script_output:
                        print("Saída dos scripts do Nmap:")
                        for k, v in script_output.items():
                            print(f"  {k}: {v}")
    except Exception as e:
        print(f"[ERRO] Nmap scripts falharam: {e}")


def osint_audit(domain):
    print(f"\n=== Auditoria detalhada: {domain} ===\n")
    ip = get_ip_info(domain)
    if ip:
        whois_info(domain)
        nslookup_info(domain)
        dig_info(domain)
        check_http(domain)
        check_robots(domain)
        check_subdomain_takeover(domain)
        open_ports = scan_ports(ip, 1, 60000, threads=1000)
        if open_ports:
            nmap_scripts_by_category(ip, open_ports, categories="default,vuln")


def main():
    while True:
        print("\n=== OSINT BY VOID32X ===")
        print("[1] Iniciar OSINT completo")
        print("[2] Sair")
        choice = input("Escolha uma opção: ").strip()
        if choice == '1':
            domain = input("Digite domínio ou IP: ").strip().replace('https://','').replace('http://','')
            osint_audit(domain)
        elif choice == '2':
            sys.exit()
        else:
            print("Opção inválida!")

if __name__ == "__main__":
    main()
