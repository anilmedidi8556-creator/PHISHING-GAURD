from app.services.attachment_detector.signatures import (
    detect_file_signature,
    check_double_extension,
    check_signature_mismatch,
    DANGEROUS_EXTENSIONS,
)
from app.services.attachment_detector.validator import (
    sanitize_filename,
    calculate_sha256,
    validate_file_size,
    MAX_ATTACHMENT_SIZE_BYTES,
)
from app.services.attachment_detector.inspector import (
    scan_attachment,
    inspect_pdf,
    inspect_office_docx_xlsx,
    inspect_legacy_ole,
    inspect_zip_archive,
)

__all__ = [
    "detect_file_signature",
    "check_double_extension",
    "check_signature_mismatch",
    "DANGEROUS_EXTENSIONS",
    "sanitize_filename",
    "calculate_sha256",
    "validate_file_size",
    "MAX_ATTACHMENT_SIZE_BYTES",
    "scan_attachment",
    "inspect_pdf",
    "inspect_office_docx_xlsx",
    "inspect_legacy_ole",
    "inspect_zip_archive",
]

