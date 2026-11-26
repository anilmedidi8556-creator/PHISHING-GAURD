import pytest
import io
import zipfile
import uuid
from app.services.attachment_detector.signatures import (
    detect_file_signature,
    check_double_extension,
    check_signature_mismatch,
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
    inspect_zip_archive,
)
from app.security.jwt import create_access_token


# Unit and integration tests for attachment detection


def test_filename_sanitization():
    unsafe = "../../../etc/passwd"
    clean = sanitize_filename(unsafe)
    assert "/" not in clean
    assert ".." not in clean

    windows_dev = "CON.pdf"
    clean_dev = sanitize_filename(windows_dev)
    assert not clean_dev.upper().startswith("CON.")

    null_byte = "file\x00name.exe"
    clean_null = sanitize_filename(null_byte)
    assert "\x00" not in clean_null


def test_file_size_validation():
    ok, _ = validate_file_size(1024)
    assert ok is True

    too_large = MAX_ATTACHMENT_SIZE_BYTES + 1000
    not_ok, err = validate_file_size(too_large)
    assert not_ok is False
    assert "exceeds" in err.lower()


def test_calculate_sha256():
    data = b"Hello Security World"
    h = calculate_sha256(data)
    assert len(h) == 64
    assert h.isalnum()


def test_double_extension_detection():
    has_double, ext = check_double_extension("invoice.pdf.exe")
    assert has_double is True
    assert ext == "exe"

    has_double2, _ = check_double_extension("normal_doc.pdf")
    assert has_double2 is False


def test_signature_detection_and_mismatch():
    pdf_bytes = b"%PDF-1.7\r\nSome PDF content..."
    detected_type, mime = detect_file_signature(pdf_bytes)
    assert detected_type == "pdf"
    assert mime == "application/pdf"
    assert check_signature_mismatch("report.pdf", detected_type) is False

    # Spoofed extension: executable pretending to be PDF
    exe_bytes = b"MZ\x90\x00\x03\x00\x00\x00Executable binary"
    exe_type, _ = detect_file_signature(exe_bytes)
    assert exe_type == "pe_executable"
    assert check_signature_mismatch("harmless_doc.pdf", exe_type) is True


def test_inspect_pdf_with_javascript():
    # PDF with embedded JavaScript
    pdf_with_js = (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >>\nendobj\n"
        b"3 0 obj\n<< /Type /Action /S /JavaScript /JS (app.alert('PWNED');) >>\nendobj\n"
    )
    res = inspect_pdf(pdf_with_js)
    assert res["has_javascript"] is True
    assert res["has_open_action"] is True
    assert len(res["reasons"]) >= 2


def test_inspect_office_docx_with_macro():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", b"<Types></Types>")
        zf.writestr("word/vbaProject.bin", b"VBA_BINARY_CODE")
    docx_bytes = buf.getvalue()

    res = inspect_office_docx_xlsx(docx_bytes)
    assert res["has_macro"] is True
    assert any("macro" in r.lower() for r in res["reasons"])


def test_inspect_zip_bomb_and_executable_inside():
    # ZIP containing an executable inside
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("payload.exe", b"MZ_binary_content")
        zf.writestr("notes.txt", b"harmless notes")
    zip_bytes = buf.getvalue()

    res = inspect_zip_archive(zip_bytes)
    assert "payload.exe" in res["suspicious_entries"]
    assert any("executable" in r.lower() for r in res["reasons"])


def test_scan_attachment_classification():
    # Safe text file
    safe_txt = b"Hello, this is a plain safe text document."
    scan_safe = scan_attachment("notes.txt", safe_txt, "text/plain")
    assert scan_safe["classification"] == "safe"
    assert scan_safe["risk_score"] < 35.0

    # Malicious double-extension executable disguised as PDF
    evil_bytes = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 100
    scan_evil = scan_attachment("invoice.pdf.exe", evil_bytes, "application/pdf")
    assert scan_evil["classification"] == "malicious"
    assert scan_evil["risk_score"] >= 70.0
    assert scan_evil["double_extension_detected"] is True


@pytest.mark.asyncio
async def test_attachment_scan_api(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    fake_pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n%%EOF"

    resp = await client.post(
        "/api/attachment/scan",
        files={"file": ("monthly_report.pdf", io.BytesIO(fake_pdf), "application/pdf")},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "scan_id" in data
    assert data["detected_file_type"] == "pdf"
    assert "sha256_hash" in data
    assert data["signature_matched"] is True


@pytest.mark.asyncio
async def test_attachment_history_api(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    sample_txt = b"Sample text content for history test"
    await client.post(
        "/api/attachment/scan",
        files={"file": ("history_test.txt", io.BytesIO(sample_txt), "text/plain")},
        headers={"Authorization": f"Bearer {token}"},
    )

    resp = await client.get(
        "/api/attachment/history",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) >= 1
    assert "filename" in items[0]
