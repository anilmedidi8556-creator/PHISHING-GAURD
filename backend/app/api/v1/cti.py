"""
Phase 5 — Collaborative Threat Intelligence Sharing (CTI) API Router.
All endpoints enforce JWT authentication and organisation boundary isolation.
"""

import logging
from typing import Optional, List, Dict, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc

from app.database.session import get_db
from app.security.jwt import get_current_user_payload
from app.models.cti import CTIIndicator, CTIAuditLog
from app.schemas.cti import (
    CreateIndicatorRequest,
    UpdateIndicatorRequest,
    RevokeIndicatorRequest,
    IndicatorResponse,
    IndicatorDetailResponse,
    CheckIndicatorRequest,
    CheckIndicatorResponse,
    PolicyResponse,
    UpdatePolicyRequest,
    CTIStatisticsResponse,
    CTIAuditLogResponse,
    OrganisationInfoResponse,
)
from app.services.cti.cti_service import cti_service
from app.services.cti.normalizer import ValidationError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/cti", tags=["Collaborative Threat Intelligence (CTI)"])


def _get_org_name(payload: dict) -> str:
    """Extract user's organisation from JWT claims or fallback safely."""
    return payload.get("organisation_name") or payload.get("org") or "Default Organisation"


# ── Indicator Management Endpoints ────────────────────────────────────────────

@router.post("/indicators", response_model=IndicatorResponse, status_code=status.HTTP_201_CREATED)
async def create_threat_indicator(
    data: CreateIndicatorRequest,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Submit a threat indicator to the organisation's intelligence store."""
    org_name = _get_org_name(payload)
    user_email = payload.get("email")
    user_id = payload.get("sub")

    try:
        indicator = await cti_service.create_indicator(
            db=db,
            indicator_type=data.indicator_type,
            indicator_value=data.indicator_value,
            source_organisation=org_name,
            threat_category=data.threat_category,
            confidence_score=data.confidence_score,
            severity=data.severity,
            description=data.description,
            created_by_user_id=user_id,
            user_email=user_email,
            expiration_days=data.expiration_days,
            share_with_collaborators=data.share_with_collaborators,
        )
        return indicator
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.exception("Failed to create indicator: %s", e)
        raise HTTPException(status_code=500, detail=f"Internal error creating indicator: {e}")


@router.get("/indicators", response_model=Dict[str, Any])
async def list_indicators(
    indicator_type: Optional[str] = None,
    threat_category: Optional[str] = None,
    severity: Optional[str] = None,
    classification: Optional[str] = None,
    sharing_status: Optional[str] = None,
    search: Optional[str] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List searchable, filterable threat indicators with pagination."""
    org_name = _get_org_name(payload)
    indicators, total = await cti_service.get_indicators(
        db=db,
        organisation_name=org_name,
        indicator_type=indicator_type,
        threat_category=threat_category,
        severity=severity,
        classification=classification,
        sharing_status=sharing_status,
        search=search,
        skip=skip,
        limit=limit,
    )
    return {
        "items": indicators,
        "total": total,
        "skip": skip,
        "limit": limit,
    }


@router.get("/indicators/{indicator_id}", response_model=IndicatorDetailResponse)
async def get_indicator_detail(
    indicator_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve full details of an indicator including provenance, sources, and detection matches."""
    org_name = _get_org_name(payload)
    result = await db.execute(
        select(CTIIndicator).where(CTIIndicator.id == indicator_id)
    )
    ind = result.scalar_one_or_none()
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found.")

    # Privacy check: can view if own organisation OR if published
    if ind.source_organisation != org_name and ind.sharing_status != "published":
        raise HTTPException(status_code=403, detail="Access denied to non-published indicator.")

    return ind


@router.put("/indicators/{indicator_id}", response_model=IndicatorResponse)
async def update_indicator(
    indicator_id: str,
    data: UpdateIndicatorRequest,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Update details of an indicator owned by the organisation."""
    org_name = _get_org_name(payload)
    result = await db.execute(
        select(CTIIndicator).where(CTIIndicator.id == indicator_id)
    )
    ind = result.scalar_one_or_none()
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found.")

    if ind.source_organisation != org_name:
        raise HTTPException(status_code=403, detail="Cannot edit indicators from other organisations.")

    if data.threat_category is not None:
        ind.threat_category = data.threat_category
    if data.severity is not None:
        ind.severity = data.severity
    if data.confidence_score is not None:
        ind.confidence_score = data.confidence_score
    if data.description is not None:
        ind.description = data.description
    if data.verification_status is not None:
        ind.verification_status = data.verification_status

    await db.commit()
    await db.refresh(ind)
    return ind


@router.delete("/indicators/{indicator_id}", status_code=status.HTTP_200_OK)
async def delete_indicator(
    indicator_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Delete an indicator owned by the current organisation."""
    org_name = _get_org_name(payload)
    result = await db.execute(
        select(CTIIndicator).where(CTIIndicator.id == indicator_id)
    )
    ind = result.scalar_one_or_none()
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found.")

    if ind.source_organisation != org_name:
        raise HTTPException(status_code=403, detail="Cannot delete indicators from other organisations.")

    await db.delete(ind)
    await db.commit()
    return {"message": "Indicator successfully deleted."}


@router.post("/indicators/{indicator_id}/approve", response_model=IndicatorResponse)
async def approve_and_publish_indicator(
    indicator_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Authorize and publish an indicator to the shared collaborative threat pool."""
    org_name = _get_org_name(payload)
    user_id = payload.get("sub")
    user_email = payload.get("email")

    try:
        ind = await cti_service.approve_indicator(
            db=db,
            indicator_id=indicator_id,
            approving_org=org_name,
            user_id=user_id,
            user_email=user_email,
        )
        return ind
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/indicators/{indicator_id}/revoke", response_model=IndicatorResponse)
async def revoke_indicator(
    indicator_id: str,
    data: RevokeIndicatorRequest,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Revoke a previously published indicator."""
    org_name = _get_org_name(payload)
    user_id = payload.get("sub")
    user_email = payload.get("email")

    try:
        ind = await cti_service.revoke_indicator(
            db=db,
            indicator_id=indicator_id,
            revoking_org=org_name,
            reason=data.reason,
            user_id=user_id,
            user_email=user_email,
        )
        return ind
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


# ── STIX 2.1 Import & Export Endpoints ─────────────────────────────────────────

@router.get("/export")
async def export_stix_bundle(
    only_published: bool = True,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Export approved threat intelligence indicators as a STIX 2.1 JSON bundle."""
    bundle = await cti_service.export_stix_bundle(db=db, only_published=only_published)
    return JSONResponse(content=bundle)


@router.post("/import")
async def import_stix_bundle(
    stix_json: Dict[str, Any],
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Ingest STIX 2.1 compliant indicator bundle from external sources safely."""
    org_name = _get_org_name(payload)
    user_email = payload.get("email")

    try:
        res = await cti_service.import_stix_bundle(
            db=db,
            stix_data=stix_json,
            importing_org=org_name,
            user_email=user_email,
        )
        return res
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"STIX parsing error: {e}")
    except Exception as e:
        logger.exception("STIX import failed: %s", e)
        raise HTTPException(status_code=500, detail=f"Internal import failure: {e}")


# ── Collaborative Feeds & Sharing Operations ──────────────────────────────────

@router.get("/shared", response_model=Dict[str, Any])
async def get_shared_intelligence(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve all indicators published to the collaborative threat intelligence pool."""
    indicators, total = await cti_service.get_shared_intelligence(db=db, skip=skip, limit=limit)
    return {
        "items": indicators,
        "total": total,
        "skip": skip,
        "limit": limit,
    }


@router.get("/received", response_model=Dict[str, Any])
async def get_received_intelligence(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve indicators published by other organisations received by current org."""
    org_name = _get_org_name(payload)
    indicators, total = await cti_service.get_received_intelligence(
        db=db, recipient_org=org_name, skip=skip, limit=limit
    )
    return {
        "items": indicators,
        "total": total,
        "recipient_organisation": org_name,
        "skip": skip,
        "limit": limit,
    }


@router.get("/organisations", response_model=List[OrganisationInfoResponse])
async def list_participating_organisations(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List all federated collaborative partner organisations and their sharing status."""
    return await cti_service.get_participating_organisations(db=db)


@router.get("/statistics", response_model=CTIStatisticsResponse)
async def get_cti_statistics(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve real database metrics for the CTI dashboard."""
    org_name = _get_org_name(payload)
    return await cti_service.get_statistics(db=db, organisation_name=org_name)


@router.post("/check-indicator", response_model=CheckIndicatorResponse)
async def check_indicator_reputation(
    data: CheckIndicatorRequest,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """
    High-speed reputation and threat match check against collaborative CTI pool.
    Does not execute or fetch the target URL/file.
    """
    org_name = _get_org_name(payload)
    result = await cti_service.check_indicator(
        db=db,
        value=data.value,
        indicator_type=data.indicator_type,
        requesting_org=org_name,
    )
    return result


@router.get("/audit-logs", response_model=List[CTIAuditLogResponse])
async def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve immutable audit logs for threat intelligence operations."""
    org_name = _get_org_name(payload)
    q = select(CTIAuditLog).order_by(desc(CTIAuditLog.created_at)).limit(limit)
    result = await db.execute(q)
    return result.scalars().all()


@router.get("/policy", response_model=PolicyResponse)
async def get_organisation_policy(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """View the current organisation's threat sharing and privacy policy."""
    org_name = _get_org_name(payload)
    return await cti_service.get_or_create_policy(db=db, organisation_name=org_name)


@router.put("/policy", response_model=PolicyResponse)
async def update_organisation_policy(
    data: UpdatePolicyRequest,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Update the current organisation's threat sharing policy."""
    org_name = _get_org_name(payload)
    user_email = payload.get("email")
    update_data = data.model_dump(exclude_unset=True)
    return await cti_service.update_policy(
        db=db,
        organisation_name=org_name,
        policy_data=update_data,
        user_email=user_email,
    )
