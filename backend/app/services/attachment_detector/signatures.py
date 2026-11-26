import re
from typing import Dict, Any, Optional, Tuple


MAGIC_SIGNATURES = [
    ("pdf", b"%PDF-", "application/pdf"),
    ("zip", b"PK\x03\x04", "application/zip"),
    ("ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage"),
    ("pe_executable", b"MZ", "application/x-dosexec"),
    ("elf_executable", b"\x7fELF", "application/x-executable"),
    ("png", b"\x89PNG\r\n\x1a\n", "image/png"),
    ("jpeg", b"\xff\xd8\xff", "image/jpeg"),
    ("gif", b"GIF87a", "image/gif"),
    ("gif", b"GIF89a", "image/gif"),
]

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "ps1", "psm1", "hta", "jar", "pif", "com", "msi", "msp", "dll", "sys",
    "iso", "img", "vhd", "lnk", "cpl", "reg"
}

DOUBLE_EXTENSION_REGEX = re.compile(
    r'\.(?:pdf|docx?|xlsx?|pptx?|txt|jpg|jpeg|png|gif|zip|rar|7z)\.([a-zA-Z0-9]{2,5})$',
    re.IGNORECASE
)


def detect_file_signature(file_bytes: bytes) -> Tuple[str, str]:
    """
    Detect actual file type and MIME type from binary signature.
    Returns (detected_type, detected_mime).
    """
    if len(file_bytes) < 4:
        # Check if text
        try:
            file_bytes.decode("utf-8")
            return "txt", "text/plain"
        except Exception:
            return "unknown", "application/octet-stream"

    # Check known magic signatures
    for file_type, magic, mime in MAGIC_SIGNATURES:
        if file_bytes.startswith(magic):
            # For ZIP, inspect if it is an Office OpenXML document
            if file_type == "zip":
                if b"[Content_Types].xml" in file_bytes[:4096]:
                    if b"word/" in file_bytes[:4096]:
                        return "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                    elif b"xl/" in file_bytes[:4096]:
                        return "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                    elif b"ppt/" in file_bytes[:4096]:
                        return "pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                return "zip", "application/zip"

            # For OLE, distinguish legacy office
            if file_type == "ole":
                if b"WordDocument" in file_bytes[:4096]:
                    return "doc", "application/msword"
                elif b"Workbook" in file_bytes[:4096] or b"Book" in file_bytes[:4096]:
                    return "xls", "application/vnd.ms-excel"
                return "ole", "application/x-ole-storage"

            return file_type, mime

    # Check if plain text
    try:
        sample = file_bytes[:4096]
        if b"\x00" not in sample:
            sample.decode("utf-8")
            return "txt", "text/plain"
    except Exception:
        pass

    return "unknown", "application/octet-stream"


def check_double_extension(filename: str) -> Tuple[bool, Optional[str]]:
    """Detect double extension patterns (e.g. invoice.pdf.exe)."""
    match = DOUBLE_EXTENSION_REGEX.search(filename)
    if match:
        hidden_ext = match.group(1).lower()
        return True, hidden_ext
    return False, None


def check_signature_mismatch(filename: str, detected_type: str) -> bool:
    """Return True if claimed file extension is radically different from detected signature."""
    lower = filename.lower()
    claimed_ext = lower.rsplit(".", 1)[-1] if "." in lower else ""

    # Safe mappings
    type_map = {
        "pdf": ["pdf"],
        "zip": ["zip", "jar", "apk"],
        "docx": ["docx", "docm", "dotx"],
        "xlsx": ["xlsx", "xlsm", "xltx"],
        "pptx": ["pptx", "pptm"],
        "doc": ["doc", "dot"],
        "xls": ["xls", "xlt"],
        "pe_executable": ["exe", "dll", "scr", "sys"],
        "elf_executable": ["elf", "so", "bin"],
        "png": ["png"],
        "jpeg": ["jpg", "jpeg", "jpe"],
        "gif": ["gif"],
        "txt": ["txt", "log", "csv", "json", "xml", "html", "htm", "eml"],
        "unknown": []
    }

    allowed_exts = type_map.get(detected_type, [])
    if detected_type == "unknown":
        return False
    if not allowed_exts:
        return False
    return claimed_ext not in allowed_exts

