from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
import asyncio

from app.services import scanner_utils
from app.services import url_analyzer
from app.core.auth import get_current_user

router = APIRouter(
    prefix="/api/scanner",
    tags=["Malicious URL Scanner"],
    dependencies=[Depends(get_current_user)]
)

class URLScanRequest(BaseModel):
    url: str


async def _validated_scan_target(url: str) -> tuple[str, list[str]]:
    try:
        return await asyncio.to_thread(url_analyzer.validate_public_target, url)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@router.post("/url")
async def scan_url(req: URLScanRequest):
    """Handles VirusTotal and AlienVault OTX checks."""
    normalized_url, _ = await _validated_scan_target(req.url)
    result = await scanner_utils.async_scan_url_combined(normalized_url)
    return result

@router.post("/advanced")
async def run_advanced_url_scan(req: URLScanRequest):
    """Handles Visual Capture, SSL Inspection, and Typosquatting checks."""
    normalized_url, resolved_ips = await _validated_scan_target(req.url)

    # Fire off the network-heavy tasks simultaneously
    ssl_task = url_analyzer.async_ssl_inspect(normalized_url, resolved_ips)
    screenshot_task = url_analyzer.async_capture_screenshot(normalized_url)
    
    # The typosquatting check is pure math and fast enough to run instantly
    phishing_result = url_analyzer.check_typosquatting(normalized_url)
    
    # Wait for the network tasks to finish
    ssl_result, screenshot_result = await asyncio.gather(
        ssl_task,
        screenshot_task,
        return_exceptions=True,
    )

    if isinstance(ssl_result, Exception):
        ssl_result = {"status": "failed", "error": "SSL inspection could not be completed."}
    if isinstance(screenshot_result, Exception):
        screenshot_result = {"status": "failed", "error": "Visual capture could not be completed."}
    
    return {
        "target": normalized_url,
        "phishing": phishing_result,
        "ssl": ssl_result,
        "visual_capture": screenshot_result
    }
