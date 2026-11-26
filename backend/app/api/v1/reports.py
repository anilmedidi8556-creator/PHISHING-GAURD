"""
Phase 6 — Research Reports API Router.
Provides endpoints for automated PDF academic research report compilation and CSV exports.
"""

import os
import uuid
import logging
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status, BackgroundTasks
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc

from app.database.session import get_db, AsyncSessionLocal
from app.security.jwt import get_current_user_payload
from app.models.evaluation import GeneratedReport
from app.schemas.evaluation import CreateReportRequest, ReportResponse
from app.services.evaluation.report_generator import report_generator, REPORTS_DIR

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/reports", tags=["Phase 6 — Research Reports"])


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def _compile_report_background(report_id: str, report_type: str, experiment_ids: List[str]):
    """Background report compilation runner with isolated DB session."""
    try:
        async with AsyncSessionLocal() as session:
            stmt = select(GeneratedReport).where(GeneratedReport.id == report_id)
            report_rec = (await session.execute(stmt)).scalar_one_or_none()
            if not report_rec:
                return

            if report_type.lower() == "csv":
                file_path = await report_generator.generate_csv_report(session, report_id, experiment_ids)
            else:
                file_path = await report_generator.generate_pdf_report(session, report_id, experiment_ids)

            file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0

            report_rec.file_path = file_path
            report_rec.file_size_bytes = file_size
            report_rec.status = "ready"
            await session.commit()
            logger.info(f"Report {report_id} compiled successfully ({file_size} bytes).")
    except Exception as exc:
        logger.exception(f"Report compilation failed for {report_id}: {exc}")
        async with AsyncSessionLocal() as session:
            stmt = select(GeneratedReport).where(GeneratedReport.id == report_id)
            report_rec = (await session.execute(stmt)).scalar_one_or_none()
            if report_rec:
                report_rec.status = "failed"
                report_rec.error_message = str(exc)
                await session.commit()


@router.post("/generate", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
async def generate_report(
    data: CreateReportRequest,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """
    Trigger compilation of an academic research report (PDF or CSV).
    Generates report and stores metadata.
    """
    user_email = payload.get("email", "researcher@phishguard.ai")
    rep_id = _uuid()

    rep = GeneratedReport(
        id=rep_id,
        report_name=data.report_name,
        report_type=data.report_type.lower(),
        experiment_ids=data.experiment_ids,
        status="generating",
        created_by=user_email,
        created_at=_utcnow(),
    )
    db.add(rep)
    await db.commit()

    try:
        if data.report_type.lower() == "csv":
            file_path = await report_generator.generate_csv_report(db, rep.id, data.experiment_ids)
        else:
            file_path = await report_generator.generate_pdf_report(db, rep.id, data.experiment_ids)

        file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        rep.file_path = file_path
        rep.file_size_bytes = file_size
        rep.status = "ready"
        await db.commit()
        await db.refresh(rep)
    except Exception as exc:
        logger.exception(f"Report generation error: {exc}")
        rep.status = "failed"
        rep.error_message = str(exc)
        await db.commit()
        await db.refresh(rep)

    return rep


@router.get("", response_model=List[ReportResponse])
async def list_reports(
    limit: int = Query(50, ge=1, le=100),
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List all compiled and pending research reports."""
    stmt = select(GeneratedReport).order_by(desc(GeneratedReport.created_at)).limit(limit)
    res = await db.execute(stmt)
    return res.scalars().all()


@router.get("/{report_id}", response_model=ReportResponse)
async def get_report_metadata(
    report_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Get metadata and generation status for a specific report."""
    stmt = select(GeneratedReport).where(GeneratedReport.id == report_id)
    rep = (await db.execute(stmt)).scalar_one_or_none()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found.")
    return rep


@router.get("/{report_id}/download")
async def download_report_file(
    report_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Download the generated report artifact (PDF document or CSV data)."""
    stmt = select(GeneratedReport).where(GeneratedReport.id == report_id)
    rep = (await db.execute(stmt)).scalar_one_or_none()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found.")

    if rep.status != "ready" or not rep.file_path or not os.path.exists(rep.file_path):
        # If still generating or file missing, compile synchronously on demand
        if rep.report_type.lower() == "csv":
            file_path = await report_generator.generate_csv_report(db, rep.id, rep.experiment_ids)
        else:
            file_path = await report_generator.generate_pdf_report(db, rep.id, rep.experiment_ids)
        rep.file_path = file_path
        rep.file_size_bytes = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        rep.status = "ready"
        await db.commit()

    media_type = "application/pdf" if rep.report_type.lower() == "pdf" else "text/csv"
    ext = rep.report_type.lower()
    filename = f"{rep.report_name.replace(' ', '_').lower()}.{ext}"

    return FileResponse(
        path=rep.file_path,
        media_type=media_type,
        filename=filename,
    )
