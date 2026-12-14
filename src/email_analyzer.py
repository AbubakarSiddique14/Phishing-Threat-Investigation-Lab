
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlparse, urlsplit, urlunsplit
from html import unescape
import re
import csv


# ==================================================
# 1. PROJECT CONFIGURATION
# ==================================================

PROJECT_DIR = Path(__file__).resolve().parent.parent

EMAIL_FILE = (
    PROJECT_DIR / "samples" / "bradesco_livelo_phishing.eml"
)

OUTPUT_DIR = PROJECT_DIR / "output"
OUTPUT_DIR.mkdir(exist_ok=True)


# ==================================================
# 2. CHECK AND PARSE EMAIL
# ==================================================

if not EMAIL_FILE.exists():
    raise FileNotFoundError(
        f"Email sample not found: {EMAIL_FILE}"
    )

with open(EMAIL_FILE, "rb") as file:
    msg = BytesParser(policy=policy.default).parse(file)

print("\n========== EMAIL ANALYSIS ==========")


# ==================================================
# 3. EXTRACT EMAIL HEADERS
# ==================================================

headers = {
    "From": msg.get("From", ""),
    "To": msg.get("To", ""),
    "Subject": msg.get("Subject", ""),
    "Date": msg.get("Date", ""),
    "Return-Path": msg.get("Return-Path", ""),
    "Message-ID": msg.get("Message-ID", ""),
    "X-Sender-IP": msg.get("X-Sender-IP", ""),
    "Received": "\n".join(msg.get_all("Received", [])),
    "Received-SPF": "\n".join(msg.get_all("Received-SPF", [])),
    "Authentication-Results": "\n".join(
        msg.get_all("Authentication-Results", [])
    )
}

for name, value in headers.items():
    print(f"\n{name}:")
    print(value if value else "Not present")


# ==================================================
# 4. EXPORT EMAIL HEADER REPORT
# ==================================================

header_file = OUTPUT_DIR / "email_headers.txt"

with open(header_file, "w", encoding="utf-8") as file:
    file.write("EMAIL HEADER INVESTIGATION\n")
    file.write("=" * 45 + "\n\n")

    for name, value in headers.items():
        file.write(f"{name}:\n")
        file.write(f"{value if value else 'Not present'}\n\n")

print(f"\nHeader report saved: {header_file}")


# ==================================================
# 5. EXTRACT SENDING IP ADDRESSES
# ==================================================

ip_addresses = set()

# Extract IP from X-Sender-IP
sender_ip = headers["X-Sender-IP"]

if sender_ip:
    found_ips = re.findall(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        sender_ip
    )
    ip_addresses.update(found_ips)

# Extract IPv4 addresses from Received headers
received_headers = msg.get_all("Received", [])

for received in received_headers:
    found_ips = re.findall(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        received
    )
    ip_addresses.update(found_ips)

print("\n========== EXTRACTED IP ADDRESSES ==========")

for ip in sorted(ip_addresses):
    print(ip)

if not ip_addresses:
    print("No IPv4 addresses extracted.")


# ==================================================
# 6. ANALYZE EMAIL AUTHENTICATION
# ==================================================

authentication_headers = msg.get_all(
    "Authentication-Results", []
)

authentication_results = []

for auth_header in authentication_headers:
    matches = re.findall(
        r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z0-9_-]+)",
        auth_header,
        re.IGNORECASE
    )

    for mechanism, result in matches:
        authentication_results.append({
            "mechanism": mechanism.upper(),
            "result": result.lower()
        })

print("\n========== AUTHENTICATION ANALYSIS ==========")

if authentication_results:
    for item in authentication_results:
        print(
            f"{item['mechanism']}: {item['result']}"
        )
else:
    print("No SPF, DKIM or DMARC results found.")

# Preserve the distinction between temporary errors and failures.
authentication_file = (
    OUTPUT_DIR / "authentication_analysis.txt"
)

with open(
    authentication_file,
    "w",
    encoding="utf-8"
) as file:

    file.write("EMAIL AUTHENTICATION ANALYSIS\n")
    file.write("=" * 45 + "\n\n")

    if authentication_results:
        for item in authentication_results:
            file.write(
                f"{item['mechanism']}: {item['result']}\n"
            )
    else:
        file.write("No authentication results found.\n")

    file.write("\nANALYST NOTES\n")
    file.write("-" * 25 + "\n")
    file.write(
        "A temperror indicates a temporary authentication "
        "evaluation problem, not a definitive failure.\n"
    )
    file.write(
        "A DKIM result of none means no DKIM signature "
        "was reported by the receiving system.\n"
    )
    file.write(
        "Authentication results should be interpreted "
        "in the context of the complete email headers.\n"
    )

print(f"\nAuthentication report saved: {authentication_file}")


# ==================================================
# 7. EXTRACT EMAIL BODY
# ==================================================

body_parts = []

if msg.is_multipart():

    for part in msg.walk():

        if part.get_content_type() in (
            "text/plain",
            "text/html"
        ):

            try:
                body_parts.append(part.get_content())
            except Exception:
                continue

else:

    try:
        body_parts.append(msg.get_content())
    except Exception:
        pass

body = "\n".join(
    str(part) for part in body_parts
)


# ==================================================
# 8. EXTRACT URLS
# ==================================================

body = unescape(body)

urls = re.findall(
    r'https?://[^\s"\'<>]+',
    body,
    re.IGNORECASE
)

# Remove common trailing punctuation
urls = [
    url.rstrip(".,;:!?)]}")
    for url in urls
]

urls = sorted(set(urls))

print("\n========== EXTRACTED URLS ==========")

for url in urls:
    print(url)


# ==================================================
# 9. CLASSIFY AND DEFANG URLS
# ==================================================

suspicious_domains = {
    "blog1seguimentmydomaine2bra.me"
}


def defang_url(url):

    parsed = urlsplit(url)

    scheme = parsed.scheme.replace("https", "hxxps")
    scheme = scheme.replace("http", "hxxp")

    hostname = parsed.hostname or ""
    defanged_hostname = hostname.replace(".", "[.]")

    # Preserve any port number
    if parsed.port:
        defanged_hostname += f":{parsed.port}"

    netloc = defanged_hostname

    if parsed.username:
        netloc = f"{parsed.username}@{netloc}"

    return urlunsplit((
        scheme,
        netloc,
        parsed.path,
        parsed.query,
        parsed.fragment
    ))


ioc_records = []

for url in urls:

    hostname = urlparse(url).hostname or ""

    if hostname.lower() in suspicious_domains:
        classification = "Suspicious"
    else:
        classification = "Not flagged"

    ioc_records.append({
        "type": "URL",
        "value": defang_url(url),
        "hostname": hostname,
        "classification": classification
    })


# ==================================================
# 10. EXPORT IOC CSV
# ==================================================

csv_file = OUTPUT_DIR / "extracted_iocs.csv"

with open(
    csv_file,
    "w",
    newline="",
    encoding="utf-8"
) as file:

    writer = csv.DictWriter(
        file,
        fieldnames=[
            "type",
            "value",
            "hostname",
            "classification"
        ]
    )

    writer.writeheader()
    writer.writerows(ioc_records)


# ==================================================
# 11. FINAL SUMMARY
# ==================================================

print("\n========== ANALYSIS COMPLETE ==========")

print(f"URLs extracted: {len(urls)}")
print(f"IP addresses extracted: {len(ip_addresses)}")
print(
    f"Authentication results extracted: "
    f"{len(authentication_results)}"
)

print("\nGenerated reports:")

print(f"IOC report: {csv_file}")
print(f"Header report: {header_file}")
print(f"Authentication report: {authentication_file}")
