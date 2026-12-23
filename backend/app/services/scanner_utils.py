import httpx
import base64
import asyncio
import logging
import os
from urllib.parse import urlparse
from dotenv import load_dotenv

# Load backend-only provider keys; never expose their values in API responses.
load_dotenv()

_PLACEHOLDER_API_KEYS = {
    "put_your_virustotal_key_here",
    "put_your_alienvault_key_here",
}


def _configured_api_key(value: str | None) -> str | None:
    value = (value or "").strip()
    return value if value and value.lower() not in _PLACEHOLDER_API_KEYS else None


def _read_api_key(name: str) -> str | None:
    return _configured_api_key(os.getenv(name))


VT_API_KEY = _read_api_key("VT_API_KEY")
OTX_API_KEY = _read_api_key("OTX_API_KEY")
logger = logging.getLogger(__name__)

missing_provider_keys = [
    provider
    for provider, key in (("VirusTotal", VT_API_KEY), ("AlienVault OTX", OTX_API_KEY))
    if not key
]
if missing_provider_keys:
    logger.warning(
        "URL reputation lookups are unavailable for: %s. Other scanner checks remain enabled.",
        ", ".join(missing_provider_keys),
    )

def extract_domain(url: str) -> str:
    """Extracts the base domain from a URL for OTX querying."""
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    return urlparse(url).netloc.split(':')[0]

async def fetch_virustotal(client: httpx.AsyncClient, target_url: str) -> dict:
    """Asynchronously queries the VirusTotal v3 API."""
    api_key = _configured_api_key(VT_API_KEY)
    if not api_key:
        return {
            "status": "not_configured",
            "message": "VirusTotal API key is not configured on the backend.",
        }

    url_id = base64.urlsafe_b64encode(target_url.encode()).decode().strip("=")
    headers = {"accept": "application/json", "x-apikey": api_key}
    
    try:
        response = await client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers, timeout=10.0)
        
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            return {"status": "completed", "stats": stats}
        elif response.status_code == 404:
            # If VT hasn't seen it, submit it for a new scan
            await client.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": target_url}, timeout=10.0)
            return {"status": "queued", "message": "New URL submitted to VT for analysis."}
        else:
            return {"status": "error", "message": f"VT API Error {response.status_code}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

async def fetch_alienvault(client: httpx.AsyncClient, target_url: str) -> dict:
    """Asynchronously queries AlienVault OTX for threat pulses linked to the domain."""
    api_key = _configured_api_key(OTX_API_KEY)
    if not api_key:
        return {
            "status": "not_configured",
            "message": "AlienVault OTX API key is not configured on the backend.",
        }

    domain = extract_domain(target_url)
    headers = {"X-OTX-API-KEY": api_key}
    
    try:
        response = await client.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general", headers=headers, timeout=10.0)
        
        if response.status_code == 200:
            data = response.json()
            pulse_count = data.get('pulse_info', {}).get('count', 0)
            # Grab the names of the top 3 most recent threat campaigns (pulses)
            recent_pulses = [p['name'] for p in data.get('pulse_info', {}).get('pulses', [])[:3]]
            
            return {
                "status": "completed", 
                "domain": domain,
                "pulse_count": pulse_count, 
                "recent_pulses": recent_pulses
            }
        elif response.status_code == 404:
            return {"status": "completed", "domain": domain, "pulse_count": 0, "recent_pulses": []}
        else:
            return {"status": "error", "message": f"OTX Error {response.status_code}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

async def async_scan_url_combined(target_url: str) -> dict:
    """Fires both API requests concurrently and merges the results."""
    async with httpx.AsyncClient() as client:
        # Create the tasks
        vt_task = fetch_virustotal(client, target_url)
        otx_task = fetch_alienvault(client, target_url)
        
        # Execute both simultaneously without blocking
        vt_result, otx_result = await asyncio.gather(vt_task, otx_task)
        
        return {
            "target": target_url,
            "virustotal": vt_result,
            "alienvault": otx_result
        }

