import re
import io
import time
import zipfile
from typing import Dict, Any, List, Tuple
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
)


MAX_ARCHIVE_ENTRIES = 1000
MAX_DECOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_COMPRESSION_RATIO = 100.0  # 100:1 threshold for zip bombs


def inspect_pdf(file_bytes: bytes) -> Dict[str, Any]:
    """Safely inspect PDF stream for dangerous objects and embedded URLs."""
    findings = {
        "has_javascript": False,
        "has_launch_action": False,
        "has_embedded_files": False,
        "has_open_action": False,
        "extracted_urls": [],
        "reasons": []
    }

    # PDF object pattern matching
    if re.search(rb'/JavaScript\b|/JS\b', file_bytes):
        findings["has_javascript"] = True
        findings["reasons"].append("PDF contains embedded JavaScript (/JavaScript or /JS stream), a common exploitation vector.")

    if re.search(rb'/Launch\b', file_bytes):
        findings["has_launch_action"] = True
        findings["reasons"].append("PDF contains /Launch action which attempts to execute an external application.")

    if re.search(rb'/EmbeddedFiles\b', file_bytes):
        findings["has_embedded_files"] = True
        findings["reasons"].append("PDF contains /EmbeddedFiles dictionary with packaged secondary payload.")

    if re.search(rb'/OpenAction\b|/AA\b', file_bytes):
        findings["has_open_action"] = True
        findings["reasons"].append("PDF contains automatic launch triggers (/OpenAction or /AA) that fire without user interaction.")

    # Extract embedded URLs
    url_matches = re.findall(rb'https?://[a-zA-Z0-9][-a-zA-Z0-9@:%._\+~#=]{0,256}\.[a-zA-Z0-9()]{1,6}\b[-a-zA-Z0-9()@:%_\+.~#?&//=]*', file_bytes)
    seen = set()
    for u in url_matches:
        try:
            url_str = u.decode("utf-8", errors="ignore").rstrip(")>]\'\"")
            if url_str not in seen:
                seen.add(url_str)
                findings["extracted_urls"].append(url_str)
        except Exception:
            pass

    return findings


def inspect_office_docx_xlsx(file_bytes: bytes) -> Dict[str, Any]:
    """Inspect DOCX/XLSX for VBA macros and external template injection."""
    findings = {
        "has_macro": False,
        "has_template_injection": False,
        "reasons": []
    }

    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            namelist = zf.namelist()
            for name in namelist:
                name_lower = name.lower()
                if "vbaproject.bin" in name_lower or "vba/" in name_lower:
                    findings["has_macro"] = True
                    findings["reasons"].append(f"Office document contains embedded VBA Macro stream ({name}).")

                # Check relationship files for external template injection
                if name_lower.endswith(".rels"):
                    try:
                        content = zf.read(name).decode("utf-8", errors="ignore")
                        if 'TargetMode="External"' in content and "attachedTemplate" in content:
                            findings["has_template_injection"] = True
                            findings["reasons"].append("Office document contains external template injection reference.")
                    except Exception:
                        pass
    except Exception as e:
        findings["reasons"].append(f"Archive structure in Office document could not be fully parsed: {e}")

    return findings


def inspect_legacy_ole(file_bytes: bytes) -> Dict[str, Any]:
    """Inspect legacy OLE Office documents (DOC, XLS) for macros."""
    findings = {
        "has_macro": False,
        "reasons": []
    }

    if b"_VBA_PROJECT" in file_bytes or b"VBA" in file_bytes:
        findings["has_macro"] = True
        findings["reasons"].append("Legacy OLE document contains VBA project storage indicator.")

    return findings


def inspect_zip_archive(file_bytes: bytes) -> Dict[str, Any]:
    """Inspect ZIP archive with anti-zip-bomb and path-traversal safeguards."""
    findings = {
        "is_zip_bomb": False,
        "has_path_traversal": False,
        "suspicious_entries": [],
        "is_encrypted": False,
        "total_entries": 0,
        "total_uncompressed_size": 0,
        "reasons": []
    }

    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            infolist = zf.infolist()
            findings["total_entries"] = len(infolist)

            if len(infolist) > MAX_ARCHIVE_ENTRIES:
                findings["is_zip_bomb"] = True
                findings["reasons"].append(f"Archive entry count ({len(infolist)}) exceeds security safety limit of {MAX_ARCHIVE_ENTRIES}.")

            total_uncompressed = 0
            compressed_total = max(1, len(file_bytes))

            for info in infolist:
                # Zip bomb size check
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_DECOMPRESSED_BYTES:
                    findings["is_zip_bomb"] = True
                    findings["reasons"].append(f"Archive uncompressed size exceeds {MAX_DECOMPRESSED_BYTES // (1024 * 1024)} MB limit.")
                    break

                # Path traversal check
                entry_name = info.filename
                if ".." in entry_name or entry_name.startswith(("/", "\\")) or ":" in entry_name:
                    findings["has_path_traversal"] = True
                    findings["reasons"].append(f"Archive entry contains path traversal pattern: {entry_name}")

                # Check if entry is encrypted
                if info.flag_bits & 0x1:
                    findings["is_encrypted"] = True

                # Check for executable or script extensions inside archive
                entry_lower = entry_name.lower()
                ext = entry_lower.rsplit(".", 1)[-1] if "." in entry_lower else ""
                if ext in DANGEROUS_EXTENSIONS:
                    findings["suspicious_entries"].append(entry_name)
                    findings["reasons"].append(f"Archive contains executable or script payload: '{entry_name}'.")

            findings["total_uncompressed_size"] = total_uncompressed
            ratio = total_uncompressed / compressed_total
            if ratio > MAX_COMPRESSION_RATIO:
                findings["is_zip_bomb"] = True
                findings["reasons"].append(f"Abnormal compression ratio ({ratio:.1f}:1) indicates potential decompression bomb.")

            if findings["is_encrypted"]:
                findings["reasons"].append("Archive contains password-protected/encrypted entries, preventing inspection.")

    except zipfile.BadZipFile:
        findings["reasons"].append("Corrupted or invalid ZIP archive header.")
    except Exception as e:
        findings["reasons"].append(f"Error inspecting archive: {e}")

    return findings


def scan_attachment(filename: str, file_bytes: bytes, claimed_mime: str = "application/octet-stream") -> Dict[str, Any]:
    """
    Perform complete safe static inspection of an uploaded attachment.
    Never executes binaries or runs macros.
    """
    start_time = time.time()
    sanitized_name = sanitize_filename(filename)
    file_size = len(file_bytes)
    sha256 = calculate_sha256(file_bytes)

    # 1. Size validation
    size_ok, size_err = validate_file_size(file_size)
    if not size_ok:
        return {
            "filename": filename,
            "sanitized_filename": sanitized_name,
            "file_size_bytes": file_size,
            "claimed_extension": sanitized_name.rsplit(".", 1)[-1] if "." in sanitized_name else "",
            "claimed_mime_type": claimed_mime,
            "detected_mime_type": "unknown",
            "detected_file_type": "rejected",
            "sha256_hash": sha256,
            "classification": "malicious",
            "risk_score": 100.0,
            "signature_matched": False,
            "double_extension_detected": False,
            "macro_detected": False,
            "pdf_javascript_detected": False,
            "extracted_urls": [],
            "suspicious_archive_entries": [],
            "detection_reasons": [size_err],
            "metadata_extracted": {},
            "scan_duration_ms": 1.0,
        }

    # 2. File signatures & MIME
    detected_type, detected_mime = detect_file_signature(file_bytes)
    claimed_ext = sanitized_name.rsplit(".", 1)[-1].lower() if "." in sanitized_name else ""

    # 3. Double extension check
    has_double_ext, hidden_ext = check_double_extension(sanitized_name)

    # 4. Extension mismatch check
    sig_mismatch = check_signature_mismatch(sanitized_name, detected_type)

    reasons = []
    metadata = {
        "detected_type": detected_type,
        "claimed_extension": claimed_ext,
        "detected_mime": detected_mime,
        "file_size_kb": round(file_size / 1024, 2),
    }

    # Heuristic scoring
    risk_score = 0.0

    if has_double_ext:
        risk_score += 45.0
        reasons.append(f"Double extension detected ('{sanitized_name}'), disguising an executable type as a harmless document.")

    if sig_mismatch:
        risk_score += 40.0
        reasons.append(
            f"File extension (.{claimed_ext}) does not match detected binary signature ({detected_type}), indicating deceptive file naming."
        )

    if detected_type in ("pe_executable", "elf_executable") or claimed_ext in DANGEROUS_EXTENSIONS:
        risk_score += 65.0
        reasons.append(f"Executable binary or script detected ({detected_type} / .{claimed_ext}), which is restricted by security policy in email attachments.")

    # 5. Type-specific deep inspection
    macro_detected = False
    pdf_js_detected = False
    extracted_urls = []
    suspicious_entries = []

    if detected_type == "pdf":
        pdf_res = inspect_pdf(file_bytes)
        if pdf_res["has_javascript"]:
            pdf_js_detected = True
            risk_score += 35.0
        if pdf_res["has_launch_action"]:
            risk_score += 40.0
        if pdf_res["has_embedded_files"]:
            risk_score += 25.0
        if pdf_res["has_open_action"]:
            risk_score += 20.0
        extracted_urls = pdf_res["extracted_urls"]
        reasons.extend(pdf_res["reasons"])
        metadata["pdf_features"] = {
            "has_js": pdf_res["has_javascript"],
            "has_launch": pdf_res["has_launch_action"],
            "has_embedded_files": pdf_res["has_embedded_files"],
            "urls_count": len(extracted_urls),
        }

    elif detected_type in ("docx", "xlsx", "pptx"):
        office_res = inspect_office_docx_xlsx(file_bytes)
        if office_res["has_macro"]:
            macro_detected = True
            risk_score += 45.0
        if office_res["has_template_injection"]:
            risk_score += 40.0
        reasons.extend(office_res["reasons"])
        metadata["office_features"] = office_res

    elif detected_type in ("doc", "xls", "ole"):
        ole_res = inspect_legacy_ole(file_bytes)
        if ole_res["has_macro"]:
            macro_detected = True
            risk_score += 40.0
        reasons.extend(ole_res["reasons"])
        metadata["ole_features"] = ole_res

    elif detected_type == "zip":
        zip_res = inspect_zip_archive(file_bytes)
        if zip_res["is_zip_bomb"]:
            risk_score += 60.0
        if zip_res["has_path_traversal"]:
            risk_score += 50.0
        if zip_res["suspicious_entries"]:
            risk_score += 45.0
            suspicious_entries = zip_res["suspicious_entries"]
        if zip_res["is_encrypted"]:
            risk_score += 20.0
        reasons.extend(zip_res["reasons"])
        metadata["zip_features"] = {
            "total_entries": zip_res["total_entries"],
            "uncompressed_bytes": zip_res["total_uncompressed_size"],
            "is_encrypted": zip_res["is_encrypted"],
        }

    # Final score calibration
    final_risk_score = round(max(0.0, min(100.0, risk_score)), 1)

    if final_risk_score < 35.0:
        classification = "safe"
        if not reasons:
            reasons.append("Static inspection completed with no malicious macros, embedded executables, or signature mismatches found.")
    elif final_risk_score < 70.0:
        classification = "suspicious"
        if not reasons:
            reasons.append("Moderate risk detected during static inspection.")
    else:
        classification = "malicious"
        if not reasons:
            reasons.append("Critical risk indicators detected: high probability malicious payload or exploit structure.")

    reasons.append("Note: Static inspection does not guarantee total absence of zero-day exploits. Safe handling practices apply.")

    duration_ms = round((time.time() - start_time) * 1000.0, 2)

    return {
        "filename": filename,
        "sanitized_filename": sanitized_name,
        "file_size_bytes": file_size,
        "claimed_extension": claimed_ext,
        "claimed_mime_type": claimed_mime,
        "detected_mime_type": detected_mime,
        "detected_file_type": detected_type,
        "sha256_hash": sha256,
        "classification": classification,
        "risk_score": final_risk_score,
        "signature_matched": not sig_mismatch,
        "double_extension_detected": has_double_ext,
        "macro_detected": macro_detected,
        "pdf_javascript_detected": pdf_js_detected,
        "extracted_urls": extracted_urls,
        "suspicious_archive_entries": suspicious_entries,
        "detection_reasons": reasons,
        "metadata_extracted": metadata,
        "scan_duration_ms": duration_ms,
    }

