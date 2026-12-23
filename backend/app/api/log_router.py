import asyncio
import base64
import binascii
import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from app.core.auth import get_current_user
from app.services import log_analyzer


MAX_LOG_BYTES = 25 * 1024 * 1024
UPLOAD_CHUNK_BYTES = 1024 * 1024

router = APIRouter(
    prefix="/api/logs",
    tags=["Log Analyzer"],
    dependencies=[Depends(get_current_user)],
)


async def _read_limited_upload(upload: UploadFile) -> bytes:
    chunks: list[bytes] = []
    total_bytes = 0
    while chunk := await upload.read(UPLOAD_CHUNK_BYTES):
        total_bytes += len(chunk)
        if total_bytes > MAX_LOG_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Log file exceeds the 25 MB upload limit.",
            )
        chunks.append(chunk)
    if not total_bytes:
        raise HTTPException(status_code=400, detail="Log file cannot be empty.")
    return b"".join(chunks)


def _decode_text_upload(content: bytes) -> str:
    try:
        if content.startswith((b"\xff\xfe", b"\xfe\xff")):
            return content.decode("utf-16")
        if content.startswith(b"<\x00") or content.startswith(b"\x00<"):
            encoding = "utf-16-le" if content.startswith(b"<\x00") else "utf-16-be"
            return content.decode(encoding)
        # UTF-16 exports without a BOM are valid UTF-8 byte sequences containing
        # NUL padding; detect endianness from the null positions before decoding.
        sample = content[:2048]
        null_count = sample.count(b"\x00")
        if null_count >= 4 and null_count / len(sample) >= 0.1:
            even_nulls = sum(
                1 for index, byte in enumerate(sample) if byte == 0 and index % 2 == 0
            )
            odd_nulls = null_count - even_nulls
            encoding = "utf-16-le" if odd_nulls > even_nulls else "utf-16-be"
            return content.decode(encoding)
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise HTTPException(
            status_code=400,
            detail="The uploaded text file must use UTF-8 or UTF-16 encoding.",
        ) from error


class Base64LogUpload(BaseModel):
    filename: str = Field(default="logs.txt", max_length=255)
    content_base64: str = Field(..., min_length=1)


async def _analyze_bytes(filename: str, content: bytes):
    suffix = Path(filename).suffix.lower()
    if suffix == ".evtx":
        with tempfile.TemporaryDirectory(prefix="cypher-evtx-") as temp_dir:
            file_path = Path(temp_dir) / "upload.evtx"
            file_path.write_bytes(content)
            try:
                return await asyncio.to_thread(log_analyzer.parse_evtx_file, file_path)
            except RuntimeError as error:
                raise HTTPException(status_code=500, detail=str(error)) from error
            except Exception as error:
                raise HTTPException(
                    status_code=400,
                    detail=f"Could not read this EVTX file: {error}",
                ) from error

    log_text = _decode_text_upload(content)
    if not log_text.strip():
        raise HTTPException(status_code=400, detail="Log content cannot be empty.")
    return await asyncio.to_thread(log_analyzer.parse_and_analyze_logs, log_text)


@router.post("/analyze")
async def analyze_logs(upload: UploadFile = File(...)):
    filename = Path(upload.filename or "logs.txt").name
    try:
        content = await _read_limited_upload(upload)
        return await _analyze_bytes(filename, content)
    finally:
        await upload.close()


@router.post("/analyze-base64")
async def analyze_logs_base64(payload: Base64LogUpload):
    """Accept base64-encoded log bytes as JSON so WAFs cannot mistake log data for an attack."""
    try:
        content = base64.b64decode(payload.content_base64, validate=True)
    except (binascii.Error, ValueError) as error:
        raise HTTPException(status_code=400, detail="Invalid base64 log content.") from error
    if len(content) > MAX_LOG_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Log file exceeds the 25 MB upload limit.",
        )
    if not content:
        raise HTTPException(status_code=400, detail="Log file cannot be empty.")
    return await _analyze_bytes(Path(payload.filename).name, content)
