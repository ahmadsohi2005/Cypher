import ssl
import socket
import asyncio
import base64
import ipaddress
import io
import logging
import re
import urllib.parse
from datetime import datetime, timezone
from urllib.parse import urlparse, urlsplit, urlunsplit
try:
    tldextract = __import__("tldextract")
except ImportError:
    tldextract = None
import httpx
import certifi
try:
    x509 = __import__("cryptography.x509", fromlist=["x509"])
except ImportError:
    x509 = None
try:
    _pil_image = __import__("PIL.Image", fromlist=["UnidentifiedImageError"])
    Image = _pil_image
    UnidentifiedImageError = _pil_image.UnidentifiedImageError
except ImportError:
    Image = None
    UnidentifiedImageError = OSError

# Try importing Playwright safely
try:
    sync_playwright = __import__("playwright.sync_api", fromlist=["sync_playwright"]).sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False
    sync_playwright = None

logger = logging.getLogger(__name__)


def _levenshtein_distance(first: str, second: str) -> int:
    """Return the edit distance without requiring an external dependency."""
    if len(first) < len(second):
        first, second = second, first
    previous_row = list(range(len(second) + 1))
    for row_index, first_char in enumerate(first, start=1):
        current_row = [row_index]
        for column_index, second_char in enumerate(second, start=1):
            current_row.append(min(
                current_row[-1] + 1,
                previous_row[column_index] + 1,
                previous_row[column_index - 1] + (first_char != second_char),
            ))
        previous_row = current_row
    return previous_row[-1]

# Dictionary of commonly spoofed brands
HIGH_VALUE_TARGETS = [
    "google", "microsoft", "paypal", "apple", 
    "amazon", "facebook", "netflix", "bankofamerica", "icloud", "chase", "wellsfargo"
]


def normalize_http_url(url: str) -> str:
    """Normalize a target URL and reject unsupported or credential-bearing URLs."""
    candidate = url.strip()
    if not candidate or "\\" in candidate or any(ord(char) < 32 for char in candidate):
        raise ValueError("Enter a valid HTTP or HTTPS URL.")

    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", candidate):
        candidate = f"http://{candidate}"

    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError as error:
        raise ValueError("Invalid target hostname or port.") from error

    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only valid HTTP and HTTPS URLs can be scanned.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials cannot be scanned.")
    if port == 0:
        raise ValueError("Target port must be between 1 and 65535.")

    return urlunsplit(
        (parsed.scheme.lower(), parsed.netloc, parsed.path, parsed.query, "")
    )


def validate_public_target(url: str) -> tuple[str, list[str]]:
    """Resolve a URL and reject any target that is not globally routable."""
    normalized_url = normalize_http_url(url)
    parsed = urlsplit(normalized_url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if hostname.lower() == "localhost" or hostname.lower().endswith(
        (".localhost", ".local")
    ):
        raise ValueError("Only public internet targets can be scanned.")

    try:
        addresses = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except OSError as error:
        raise ValueError("Target hostname could not be resolved.") from error

    public_addresses = []
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address[4][0].split("%", 1)[0])
        except ValueError as error:
            raise ValueError("Target hostname resolved to an invalid address.") from error

        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError("Only public internet targets can be scanned.")
        public_addresses.append(str(ip))

    if not public_addresses:
        raise ValueError("Target hostname did not resolve to a public address.")

    return normalized_url, list(dict.fromkeys(public_addresses))


def extract_domain_name(url: str) -> str:
    """Uses the official Public Suffix List to extract the domain name."""
    try:
        hostname = urlsplit(normalize_http_url(url)).hostname or ""
    except ValueError:
        return ""
    if tldextract is not None:
        extracted = tldextract.extract(hostname)
        return extracted.domain.lower()

    labels = hostname.rstrip(".").lower().split(".")
    if len(labels) < 2:
        return labels[0] if labels else ""

    # Preserve common country-code second-level suffixes in the fallback.
    compound_suffixes = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz"}
    suffix = ".".join(labels[-2:])
    return labels[-3] if suffix in compound_suffixes and len(labels) >= 3 else labels[-2]

# --- 1. PHISHING & TYPOSQUATTING ENGINE ---
def check_typosquatting(url: str) -> dict:
    domain_name = extract_domain_name(url)
    if not domain_name:
        return {"status": "unknown", "message": "Could not identify a registrable domain."}

    hostname = urlsplit(normalize_http_url(url)).hostname or ""
    subdomain_labels = []
    if tldextract is not None:
        extracted = tldextract.extract(hostname)
        subdomain_labels = extracted.subdomain.lower().split(".") if extracted.subdomain else []
    else:
        labels = hostname.rstrip(".").lower().split(".")
        compound_suffixes = {
            "co.uk", "org.uk", "ac.uk", "com.au", "net.au",
            "org.au", "co.jp", "co.nz",
        }
        suffix_size = 2 if ".".join(labels[-2:]) in compound_suffixes else 1
        subdomain_labels = labels[: -(suffix_size + 1)]

    for target in HIGH_VALUE_TARGETS:
        if domain_name == target:
            return {"status": "safe", "message": f"Exact match for known brand: {target}"}

        distance = _levenshtein_distance(domain_name, target)

        brand_token_match = re.search(
            rf"(?<![a-z0-9]){re.escape(target)}(?![a-z0-9])",
            domain_name,
        )
        brand_subdomain_match = target in subdomain_labels
        if 0 < distance <= 2 or brand_token_match or brand_subdomain_match:
            reason = (
                "Brand name appears in a subdomain"
                if brand_subdomain_match
                else "Brand name appears as a separate domain token"
                if brand_token_match
                else f"High probability of typosquatting. Imitating: {target}"
            )
            return {
                "status": "malicious",
                "flagged_brand": target,
                "distance": distance if 0 < distance <= 2 else "Brand Token Match",
                "message": reason,
            }

    return {"status": "safe", "message": "No obvious typosquatting detected."}

# --- 2. SSL/TLS INSPECTOR ---
def _certificate_for_address(
    address: str,
    hostname: str,
    port: int,
    context: ssl.SSLContext,
) -> bytes:
    with socket.create_connection((address, port), timeout=8) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            return ssock.getpeercert(binary_form=True)


def sync_ssl_inspect(
    url: str,
    validated_ips: list[str] | None = None,
) -> dict:
    try:
        normalized_url = normalize_http_url(url)
        parsed = urlsplit(normalized_url)
        hostname = parsed.hostname
        port = parsed.port if parsed.port is not None else 443
    except ValueError:
        return {"status": "failed", "error": "Invalid target hostname or port."}

    if not hostname:
        return {"status": "failed", "error": "Invalid target hostname."}

    if validated_ips is None:
        try:
            _, validated_ips = validate_public_target(normalized_url)
        except ValueError as error:
            return {"status": "failed", "error": str(error)}

    if not validated_ips:
        return {"status": "failed", "error": "Target hostname did not resolve to a public address."}

    verification_error = None
    connection_error = None
    try:
        ctx = ssl.create_default_context(cafile=certifi.where())
    except OSError as error:
        return {"status": "failed", "error": f"Could not initialize SSL inspection: {error}"}

    for address in validated_ips:
        try:
            certificate_bytes = _certificate_for_address(address, hostname, port, ctx)
            return _certificate_details(
                certificate_bytes,
                hostname,
                port,
                trusted=True,
            )
        except ssl.SSLCertVerificationError:
            verification_error = "The certificate chain or hostname could not be verified."
        except ssl.SSLError:
            verification_error = "The TLS certificate could not be verified."
        except socket.timeout:
            connection_error = "SSL inspection timed out. Port is unreachable."
        except ConnectionRefusedError:
            connection_error = f"Port {port} connection refused (No SSL service active)."
        except OSError as error:
            connection_error = f"Could not connect for SSL inspection: {error}"

    if verification_error is None:
        return {
            "status": "failed",
            "error": connection_error or "Could not connect for SSL inspection.",
        }

    # Retrieve certificate details even when the certificate is expired or untrusted.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for address in validated_ips:
        try:
            certificate_bytes = _certificate_for_address(address, hostname, port, ctx)
            return _certificate_details(
                certificate_bytes,
                hostname,
                port,
                trusted=False,
                trust_error=verification_error,
            )
        except socket.timeout:
            connection_error = f"SSL inspection timed out. Port {port} is unreachable."
        except ConnectionRefusedError:
            connection_error = f"Port {port} connection refused (No SSL service active)."
        except ssl.SSLError:
            connection_error = "The TLS certificate could not be inspected."
        except OSError as error:
            connection_error = f"SSL inspection error: {error}"

    return {
        "status": "failed",
        "error": connection_error or "The TLS certificate could not be inspected.",
    }


def _certificate_details(
    certificate_bytes: bytes,
    hostname: str,
    port: int,
    trusted: bool,
    trust_error: str | None = None,
) -> dict:
    if x509 is None:
        return {"status": "failed", "error": "Certificate analysis requires the cryptography package."}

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


async def async_ssl_inspect(
    url: str,
    validated_ips: list[str] | None = None,
) -> dict:
    """Wraps SSL inspection in a background thread."""
    return await asyncio.to_thread(sync_ssl_inspect, url, validated_ips)

# --- 3. SAFE VISUAL CAPTURE ---
def sync_capture_screenshot_playwright(
    url: str,
    validated_ips: list[str] | None = None,
) -> dict:
    """Attempts local headless Chromium screenshot if Playwright is present."""
    if not PLAYWRIGHT_AVAILABLE or sync_playwright is None:
        return {"status": "failed", "error": "Playwright not installed"}

    try:
        normalized_url = normalize_http_url(url)
        if validated_ips is None:
            normalized_url, validated_ips = validate_public_target(normalized_url)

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
                blocked_requests = []

                def guard_request(route):
                    request_url = route.request.url
                    if request_url.startswith(("data:", "blob:", "about:")):
                        route.continue_()
                        return
                    try:
                        validate_public_target(request_url)
                    except ValueError:
                        blocked_requests.append(True)
                        route.abort()
                    else:
                        route.continue_()

                page.route("**/*", guard_request)
                try:
                    page.goto(normalized_url, timeout=10000, wait_until="domcontentloaded")
                    page.wait_for_timeout(1000)
                except Exception:
                    if blocked_requests or urlparse(page.url).scheme not in {"http", "https"}:
                        raise

                if blocked_requests:
                    raise ValueError("The page attempted to access a non-public URL.")

                screenshot_bytes = page.screenshot(type="png")
                return {
                    "status": "success",
                    "image_data": f"data:image/png;base64,{base64.b64encode(screenshot_bytes).decode('ascii')}",
                }
            finally:
                browser.close()
    except ValueError as error:
        return {"status": "failed", "error": str(error)}
    except Exception as error:
        logger.warning("Local screenshot capture failed: %s", error)
        return {"status": "failed", "error": "Local browser capture failed."}

async def fetch_cloud_screenshot(url: str) -> dict:
    """Fetch a rendered screenshot, retrying until the remote capture is an actual image."""
    try:
        normalized_url, _ = await asyncio.to_thread(
            validate_public_target,
            url,
        )
    except ValueError as error:
        return {"status": "failed", "error": str(error)}

    encoded_url = urllib.parse.quote(normalized_url, safe='')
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
    if Image is None:
        return False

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
    try:
        url, validated_ips = await asyncio.to_thread(validate_public_target, url)
    except ValueError as error:
        return {"status": "failed", "error": str(error)}

    # Try local Playwright first if available
    if PLAYWRIGHT_AVAILABLE:
        result = await asyncio.to_thread(
            sync_capture_screenshot_playwright,
            url,
            validated_ips,
        )
        if result.get("status") == "success":
            return result

    # Fallback to cloud screenshot provider
    return await fetch_cloud_screenshot(url)
