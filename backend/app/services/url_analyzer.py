import ssl
import socket
import asyncio
import base64
import io
import logging
import urllib.parse
from datetime import datetime, timezone
from urllib.parse import urlparse
import tldextract
import Levenshtein
import httpx
import certifi
from cryptography import x509
from PIL import Image, UnidentifiedImageError

# Try importing Playwright safely
try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False
    sync_playwright = None

logger = logging.getLogger(__name__)

# Dictionary of commonly spoofed brands
HIGH_VALUE_TARGETS = [
    "google", "microsoft", "paypal", "apple", 
    "amazon", "facebook", "netflix", "bankofamerica", "icloud", "chase", "wellsfargo"
]

def extract_domain_name(url: str) -> str:
    """Uses the official Public Suffix List to extract the domain name."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    extracted = tldextract.extract(url)
    return extracted.domain.lower()

# --- 1. PHISHING & TYPOSQUATTING ENGINE ---
def check_typosquatting(url: str) -> dict:
    domain_name = extract_domain_name(url)

    for target in HIGH_VALUE_TARGETS:
        if domain_name == target:
            return {"status": "safe", "message": f"Exact match for known brand: {target}"}

        # Check for Levenshtein distance OR if the target brand is hidden inside the string (e.g., br-icloud)
        distance = Levenshtein.distance(domain_name, target)

        if 0 < distance <= 2 or target in domain_name:
            return {
                "status": "malicious",
                "flagged_brand": target,
                "distance": distance if 0 < distance <= 2 else "Substring Match",
                "message": f"High probability of typosquatting. Imitating: {target}"
            }

    return {"status": "safe", "message": "No obvious typosquatting detected."}

# --- 2. SSL/TLS INSPECTOR ---
def sync_ssl_inspect(url: str) -> dict:
    normalized_url = url if url.startswith(("http://", "https://")) else f"https://{url}"
    try:
        parsed = urlparse(normalized_url)
        hostname = parsed.hostname
        port = parsed.port or 443
    except ValueError:
        return {"status": "failed", "error": "Invalid target hostname or port."}

    if not hostname:
        return {"status": "failed", "error": "Invalid target hostname."}

    verification_error = None
    try:
        ctx = ssl.create_default_context(cafile=certifi.where())
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                return _certificate_details(
                    ssock.getpeercert(binary_form=True),
                    hostname,
                    port,
                    trusted=True,
                )
    except ssl.SSLCertVerificationError:
        verification_error = "The certificate chain could not be verified."
    except ssl.SSLError:
        verification_error = "The TLS certificate could not be verified."
    except socket.timeout:
        return {"status": "failed", "error": "SSL inspection timed out. Port is unreachable."}
    except socket.gaierror:
        return {"status": "failed", "error": "Domain is offline or DNS resolution failed."}
    except ConnectionRefusedError:
        return {"status": "failed", "error": f"Port {port} connection refused (No SSL service active)."}
    except OSError as error:
        return {"status": "failed", "error": f"Could not connect for SSL inspection: {error}"}

    # Retrieve certificate details even when the certificate is expired or untrusted.
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                return _certificate_details(
                    ssock.getpeercert(binary_form=True),
                    hostname,
                    port,
                    trusted=False,
                    trust_error=verification_error,
                )
    except socket.timeout:
        return {"status": "failed", "error": f"SSL inspection timed out. Port {port} is unreachable."}
    except socket.gaierror:
        return {"status": "failed", "error": "Domain is offline or sinkholed (DNS Resolution Failed)."}
    except ConnectionRefusedError:
        return {"status": "failed", "error": f"Port {port} connection refused (No SSL service active)."}
    except Exception as e:
        return {"status": "failed", "error": f"SSL inspection error: {str(e)}"}


def _certificate_details(
    certificate_bytes: bytes,
    hostname: str,
    port: int,
    trusted: bool,
    trust_error: str | None = None,
) -> dict:
    certificate = x509.load_der_x509_certificate(certificate_bytes)
    issuer = (
        certificate.issuer.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATION_NAME)
        or certificate.issuer.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    )
    not_before = (
        certificate.not_valid_before_utc
        if hasattr(certificate, "not_valid_before_utc")
        else certificate.not_valid_before.replace(tzinfo=timezone.utc)
    )
    not_after = (
        certificate.not_valid_after_utc
        if hasattr(certificate, "not_valid_after_utc")
        else certificate.not_valid_after.replace(tzinfo=timezone.utc)
    )
    now = datetime.now(timezone.utc)

    return {
        "status": "success",
        "hostname": hostname,
        "port": port,
        "issuer": issuer[0].value if issuer else "Unknown Issuer",
        "days_remaining": (not_after - now).days,
        "expires": not_after.strftime("%Y-%m-%d"),
        "certificate_valid": not_before <= now <= not_after,
        "trusted": trusted,
        "trust_error": trust_error,
    }


async def async_ssl_inspect(url: str) -> dict:
    """Wraps SSL inspection in a background thread."""
    return await asyncio.to_thread(sync_ssl_inspect, url)

# --- 3. SAFE VISUAL CAPTURE ---
def sync_capture_screenshot_playwright(url: str) -> dict:
    """Attempts local headless Chromium screenshot if Playwright is present."""
    if not PLAYWRIGHT_AVAILABLE or sync_playwright is None:
        return {"status": "failed", "error": "Playwright not installed"}

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                context = browser.new_context(
                    ignore_https_errors=True,
                    viewport={"width": 1280, "height": 720},
                )
                page = context.new_page()
                try:
                    page.goto(url, timeout=10000, wait_until="domcontentloaded")
                    page.wait_for_timeout(1000)
                except Exception:
                    if urlparse(page.url).scheme not in {"http", "https"}:
                        raise

                screenshot_bytes = page.screenshot(type="png")
                return {
                    "status": "success",
                    "image_data": f"data:image/png;base64,{base64.b64encode(screenshot_bytes).decode('ascii')}",
                }
            finally:
                browser.close()
    except Exception as error:
        logger.warning("Local screenshot capture failed: %s", error)
        return {"status": "failed", "error": "Local browser capture failed."}

async def fetch_cloud_screenshot(url: str) -> dict:
    """Fetch a rendered screenshot, retrying until the remote capture is an actual image."""
    encoded_url = urllib.parse.quote(url, safe='')
    mshots_url = f"https://s0.wp.com/mshots/v1/{encoded_url}?w=1280&h=720"
    last_error = "Screenshot provider did not return an image."

    try:
        async with httpx.AsyncClient(timeout=2.5, follow_redirects=True) as client:
            for attempt in range(4):
                response = await client.get(mshots_url)
                content_type = response.headers.get("content-type", "").split(";", 1)[0].lower()
                if (
                    response.status_code == 200
                    and len(response.content) >= 1024
                    and _is_supported_image(response.content, content_type)
                ):
                    image_data = base64.b64encode(response.content).decode("ascii")
                    normalized_type = "image/jpeg" if content_type == "image/jpg" else content_type
                    return {
                        "status": "success",
                        "image_data": f"data:{normalized_type};base64,{image_data}",
                    }

                last_error = (
                    "Screenshot provider returned an unsupported image format."
                    if content_type.startswith("image/")
                    else "Screenshot provider is still generating the preview."
                )
                if attempt < 3:
                    await asyncio.sleep(1)
    except httpx.HTTPError as error:
        logger.warning("Remote screenshot capture failed: %s", error)
        last_error = "Could not reach the screenshot provider."

    return {"status": "failed", "error": last_error}


def _is_supported_image(content: bytes, content_type: str) -> bool:
    has_supported_signature = (
        content_type == "image/png" and content.startswith(b"\x89PNG\r\n\x1a\n")
    ) or (
        content_type in {"image/jpeg", "image/jpg"} and content.startswith(b"\xff\xd8\xff")
    ) or (
        content_type == "image/webp"
        and content.startswith(b"RIFF")
        and content[8:12] == b"WEBP"
    )
    if not has_supported_signature:
        return False

    try:
        with Image.open(io.BytesIO(content)) as image:
            image.verify()
        return True
    except (UnidentifiedImageError, OSError):
        return False

async def async_capture_screenshot(url: str) -> dict:
    """
    Executes screenshot capture:
    1. Tries local Playwright Chromium (if installed).
    2. Seamlessly falls back to fast cloud screenshot engine if Playwright is missing or fails.
    """
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    # Try local Playwright first if available
    if PLAYWRIGHT_AVAILABLE:
        result = await asyncio.to_thread(sync_capture_screenshot_playwright, url)
        if result.get("status") == "success":
            return result

    # Fallback to cloud screenshot provider
    return await fetch_cloud_screenshot(url)
