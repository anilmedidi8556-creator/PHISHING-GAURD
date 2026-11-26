import os
import re
import hashlib
import tempfile
from typing import Tuple


MAX_ATTACHMENT_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB limit
RESERVED_DEVICE_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
}


def sanitize_filename(filename: str) -> str:
    """Sanitize filename to prevent directory traversal and filesystem attacks."""
    if not filename:
        return "unnamed_attachment.bin"

    # Strip directory separators
    clean = os.path.basename(filename.replace("\\", "/"))
    # Remove null bytes and control chars
    clean = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', clean)
    # Remove dangerous characters
    clean = re.sub(r'[<>:"|?*]', '_', clean)
    # Strip leading/trailing dots and spaces
    clean = clean.strip(". ")

    # Check Windows reserved names
    base_name = clean.rsplit(".", 1)[0].upper()
    if base_name in RESERVED_DEVICE_NAMES:
        clean = f"safe_{clean}"

    if not clean:
        clean = "attachment.bin"

    # Truncate length
    if len(clean) > 200:
        parts = clean.rsplit(".", 1)
        if len(parts) == 2:
            clean = parts[0][:190] + "." + parts[1][:10]
        else:
            clean = clean[:200]

    return clean


sanitise_filename = sanitize_filename


def calculate_sha256(file_bytes: bytes) -> str:
    """Calculate SHA-256 hash of file content."""
    hasher = hashlib.sha256()
    hasher.update(file_bytes)
    return hasher.hexdigest()


def validate_file_size(file_size: int) -> Tuple[bool, str]:
    """Validate file size against policy limits."""
    if file_size > MAX_ATTACHMENT_SIZE_BYTES:
        return False, f"File size exceeds maximum permitted threshold of {MAX_ATTACHMENT_SIZE_BYTES // (1024 * 1024)} MB."
    return True, ""

