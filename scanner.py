import difflib
import email
from email import policy
import ipaddress
import re
from urllib.parse import urlparse
from datetime import datetime, timezone

import cv2
import fitz  # PyMuPDF
import numpy as np
import requests
import whois
import socket

TRUSTED_BRANDS = [
    "google.com", "microsoft.com", "paypal.com", "amazon.com",
    "apple.com", "netflix.com", "sbi.co.in", "hdfcbank.com", "icicibank.com"
]

RISKY_TLDS = (".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz", ".work", ".zip")


def decode_qr_from_bytes(image_bytes: bytes) -> str | None:
    """Finds and reads a link hidden inside a QR code image."""
    file_array = np.frombuffer(image_bytes, np.uint8)
    img = cv2.imdecode(file_array, cv2.IMREAD_COLOR)
    if img is None:
        return None
    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)
    return data.strip() if data else None


def extract_qr_from_pdf_bytes(pdf_bytes: bytes, max_pages: int = 5) -> list[str]:
    """Renders PDF pages in memory and extracts any hidden QR code content."""
    extracted = []
    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        for page in doc[:max_pages]:
            pix = page.get_pixmap(matrix=fitz.Matrix(2, 2))
            qr_data = decode_qr_from_bytes(pix.tobytes("png"))
            if qr_data and qr_data not in extracted:
                extracted.append(qr_data)
        doc.close()
    except Exception:
        pass
    return extracted


def parse_email_file(eml_bytes: bytes) -> dict:
    """Extracts sender info, auth headers, links, and QR codes from image/PDF attachments."""
    msg = email.message_from_bytes(eml_bytes, policy=policy.default)
    sender = str(msg.get("From", "Unknown"))
    subject = str(msg.get("Subject", "No Subject"))
    auth_header = str(msg.get("Authentication-Results", "")).lower()

    auth_warning = None
    if "spf=fail" in auth_header or "dkim=fail" in auth_header or "dmarc=fail" in auth_header:
        auth_warning = "Sender identity check failed (possible forged sender address)."

    found_urls = set()
    qr_urls = set()

    for part in msg.walk():
        content_type = part.get_content_type()
        filename = (part.get_filename() or "").lower()

        if content_type in ("text/plain", "text/html"):
            body = part.get_content()
            links = re.findall(r"https?://[^\s<>\"']+", str(body))
            found_urls.update(links)
        elif content_type.startswith("image/"):
            img_data = part.get_payload(decode=True)
            if img_data:
                qr_link = decode_qr_from_bytes(img_data)
                if qr_link and qr_link.startswith("http"):
                    qr_urls.add(qr_link)
                    found_urls.add(qr_link)
        elif content_type == "application/pdf" or filename.endswith(".pdf"):
            pdf_data = part.get_payload(decode=True)
            if pdf_data:
                for qr_link in extract_qr_from_pdf_bytes(pdf_data):
                    if qr_link.startswith("http"):
                        qr_urls.add(qr_link)
                        found_urls.add(qr_link)

    return {
        "sender": sender,
        "subject": subject,
        "auth_warning": auth_warning,
        "urls": list(found_urls),
        "qr_urls": list(qr_urls),
    }


def unmask_redirect(url: str) -> str:
    """Safely follows public shortened links while blocking internal/private IPs (SSRF protection)."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return url
    try:
        resolved_ip = socket.gethostbyname(parsed.hostname)
        ip_obj = ipaddress.ip_address(resolved_ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            return url
        response = requests.head(url, headers={"User-Agent": "Mozilla/5.0"}, allow_redirects=True, timeout=5)
        return response.url
    except Exception:
        return url


def check_domain_age_days(domain: str) -> int | None:
    """Returns how many days old the website domain is."""
    try:
        info = whois.whois(domain)
        created = info.creation_date
        if isinstance(created, list):
            created = created[0]
        if not created:
            return None
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - created).days
        return max(age, 0)
    except Exception:
        return None


def is_ip_address(domain: str) -> bool:
    """Checks if the host is a raw IP address instead of a domain name."""
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def check_brand_spoofing(domain: str) -> str | None:
    """Detects typosquatted domains and fake brand subdomains (e.g., paypal.com.evil.xyz)."""
    clean_domain = domain.lower().removeprefix("www.")
    for brand in TRUSTED_BRANDS:
        if clean_domain == brand or clean_domain.endswith(f".{brand}"):
            return None

        brand_keyword = brand.split(".")[0]
        if len(brand_keyword) >= 4 and brand_keyword in clean_domain:
            return f"Subdomain/keyword spoofing of '{brand}'"

        similarity = difflib.SequenceMatcher(None, clean_domain, brand).ratio()
        if 0.75 <= similarity < 1.0:
            return f"Lookalike spelling mimicking '{brand}'"
    return None


def check_urlhaus(url: str, auth_key: str) -> bool:
    """Checks if the link is reported in the free URLhaus malware database."""
    if not auth_key:
        return False
    try:
        res = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url},
            headers={"Auth-Key": auth_key},
            timeout=5,
        )
        return res.json().get("query_status") == "ok"
    except Exception:
        return False


def analyze_url(raw_url: str, urlhaus_key: str = "") -> dict:
    """Runs all security checks on a link and returns a 0-100 risk score with plain reasons."""
    score = 0
    reasons = []

    final_url = unmask_redirect(raw_url)
    if final_url != raw_url:
        score += 15
        reasons.append(f"Hidden redirect detected: link secretly points to {final_url}")

    parsed = urlparse(final_url)
    domain = parsed.netloc.split(":")[0].lower()

    if parsed.scheme != "https":
        score += 15
        reasons.append("Unencrypted connection (uses HTTP instead of HTTPS).")

    if is_ip_address(domain):
        score += 40
        reasons.append(f"Raw IP address used instead of a registered website name ({domain}).")
        age_days = None
    else:
        if domain.endswith(RISKY_TLDS):
            score += 20
            reasons.append(f"High-risk domain extension frequently abused in scam campaigns ({domain}).")

        age_days = check_domain_age_days(domain)
        if age_days is not None:
            if age_days < 30:
                score += 40
                reasons.append(f"Brand-new website: created only {age_days} days ago.")
            elif age_days < 90:
                score += 15
                reasons.append(f"Young website: created {age_days} days ago.")
        else:
            score += 10
            reasons.append("Could not verify website registration age.")

        spoof_reason = check_brand_spoofing(domain)
        if spoof_reason:
            score += 45
            reasons.append(f"Brand impersonation: {spoof_reason}.")

    if check_urlhaus(final_url, urlhaus_key):
        score += 70
        reasons.append("Flagged in URLhaus global scam/malware database.")

    score = min(score, 100)
    if score >= 60:
        verdict = "DANGEROUS"
    elif score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    if not reasons:
        reasons.append("No common scam warning signs found.")

    return {
        "original_url": raw_url,
        "final_url": final_url,
        "domain": domain,
        "age_days": age_days,
        "score": score,
        "verdict": verdict,
        "reasons": reasons,
    }