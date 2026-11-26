"""
Collaborative Threat Intelligence (CTI) Service Orchestrator.
Manages indicator collection, normalisation, deduplication, policy-based sharing,
reputation scoring, STIX 2.1 import/export, and audit logging.
"""

import logging
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple

from sqlalchemy import select, func, and_, or_, desc
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.cti import (
    CTIIndicator,
    CTIIndicatorSource,
    CTISharingRecord,
    CTIOrganisationPolicy,
    CTIIndicatorMatch,
    CTIAuditLog,
    IndicatorType,
    ThreatCategory,
    SeverityLevel,
    VerificationStatus,
    SharingStatus,
    IndicatorClassification,
    CTIAuditAction,
)
from app.services.cti.normalizer import normalize_indicator, ValidationError
from app.services.cti.reputation import calculate_reputation_score
from app.services.cti.stix import (
    indicator_to_stix,
    create_stix_bundle,
    parse_stix_bundle,
)

logger = logging.getLogger(__name__)

# Known simulated organisations in PhishGuard AI
SIMULATED_ORGS = ["organisation_a", "organisation_b", "organisation_c"]


class CTIService:
    """Enterprise Collaborative Threat Intelligence Manager."""

    async def log_audit(
        self,
        db: AsyncSession,
        organisation_name: str,
        action: str,
        user_email: Optional[str] = None,
        indicator_id: Optional[str] = None,
        indicator_value: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> CTIAuditLog:
        """Create an immutable audit log record."""
        audit = CTIAuditLog(
            id=str(uuid.uuid4()),
            organisation_name=organisation_name,
            user_email=user_email,
            action=action,
            indicator_id=indicator_id,
            indicator_value=indicator_value,
            details=details,
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit)
        return audit

    async def get_or_create_policy(
        self, db: AsyncSession, organisation_name: str
    ) -> CTIOrganisationPolicy:
        """Retrieve or initialize organisation-level sharing policies."""
        result = await db.execute(
            select(CTIOrganisationPolicy).where(
                CTIOrganisationPolicy.organisation_name == organisation_name
            )
        )
        policy = result.scalar_one_or_none()
        if not policy:
            policy = CTIOrganisationPolicy(
                id=str(uuid.uuid4()),
                organisation_name=organisation_name,
                sharing_enabled=True,
                auto_share_enabled=False,  # Manual approval required by default
                min_confidence_to_share=60.0,
                auto_share_severity=SeverityLevel.high.value,
                anonymize_source=False,
                allow_incoming=True,
                quarantine_on_cti_match=True,
                updated_at=datetime.now(timezone.utc),
            )
            db.add(policy)
            await db.commit()
            await db.refresh(policy)
        return policy

    async def update_policy(
        self,
        db: AsyncSession,
        organisation_name: str,
        policy_data: Dict[str, Any],
        user_email: Optional[str] = None,
    ) -> CTIOrganisationPolicy:
        """Update an organisation's sharing policy."""
        policy = await self.get_or_create_policy(db, organisation_name)
        for key, val in policy_data.items():
            if hasattr(policy, key) and key != "id" and key != "organisation_name":
                setattr(policy, key, val)
        policy.updated_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(policy)

        await self.log_audit(
            db,
            organisation_name=organisation_name,
            action=CTIAuditAction.policy_updated.value,
            user_email=user_email,
            details=policy_data,
        )
        await db.commit()
        return policy

    async def create_indicator(
        self,
        db: AsyncSession,
        indicator_type: str,
        indicator_value: str,
        source_organisation: str,
        threat_category: str = ThreatCategory.phishing.value,
        confidence_score: float = 60.0,
        severity: str = SeverityLevel.medium.value,
        description: Optional[str] = None,
        verification_status: str = VerificationStatus.unverified.value,
        created_by_user_id: Optional[str] = None,
        user_email: Optional[str] = None,
        expiration_days: Optional[int] = 30,
        share_with_collaborators: bool = False,
    ) -> CTIIndicator:
        """
        Ingests, normalizes, deduplicates, and scores a threat indicator.
        Enforces organisation privacy boundary and sharing policy.
        """
        # 1. Validation & normalization
        orig_val, norm_val = normalize_indicator(indicator_type, indicator_value)

        # 2. Expiration
        now = datetime.now(timezone.utc)
        exp_dt = (now + timedelta(days=expiration_days)) if expiration_days else None

        # 3. Check for existing indicator (Deduplication)
        result = await db.execute(
            select(CTIIndicator)
            .where(
                and_(
                    CTIIndicator.normalized_value == norm_val,
                    CTIIndicator.indicator_type == indicator_type,
                )
            )
            .options(selectinload(CTIIndicator.sources))
        )
        existing = result.scalar_one_or_none()

        if existing:
            # Update existing indicator observation
            existing.last_observed = now
            existing.report_count += 1
            if description and not existing.description:
                existing.description = description

            # Check if this organisation has already reported this indicator
            source_exists = any(s.organisation_name == source_organisation for s in existing.sources)
            if not source_exists:
                src = CTIIndicatorSource(
                    id=str(uuid.uuid4()),
                    indicator_id=existing.id,
                    organisation_name=source_organisation,
                    confidence_score=confidence_score,
                    classification=existing.classification,
                    reported_at=now,
                    context=description,
                )
                db.add(src)

            # Recalculate reputation
            unique_orgs = len(set([s.organisation_name for s in existing.sources] + [source_organisation]))
            rep_data = calculate_reputation_score(
                base_confidence=max(existing.confidence_score, confidence_score),
                unique_reporting_orgs=unique_orgs,
                verification_status=existing.verification_status,
                last_observed=existing.last_observed,
                expiration_timestamp=existing.expiration_timestamp,
            )
            existing.reputation_score = rep_data["reputation_score"]
            existing.classification = rep_data["classification"]
            existing.updated_at = now

            await self.log_audit(
                db,
                organisation_name=source_organisation,
                action=CTIAuditAction.updated.value,
                user_email=user_email,
                indicator_id=existing.id,
                indicator_value=existing.indicator_value,
                details={"event": "duplicate_reobservation", "report_count": existing.report_count},
            )
            await db.commit()
            await db.refresh(existing)
            return existing

        # 4. New Indicator: determine initial sharing status based on organisation policy
        policy = await self.get_or_create_policy(db, source_organisation)
        sharing_status = SharingStatus.draft.value

        auto_share = False
        if share_with_collaborators or (policy.sharing_enabled and policy.auto_share_enabled):
            if share_with_collaborators or confidence_score >= policy.min_confidence_to_share:
                auto_share = True
                sharing_status = SharingStatus.published.value

        rep_data = calculate_reputation_score(
            base_confidence=confidence_score,
            unique_reporting_orgs=1,
            verification_status=verification_status,
            last_observed=now,
            expiration_timestamp=exp_dt,
        )

        indicator_id = str(uuid.uuid4())
        indicator = CTIIndicator(
            id=indicator_id,
            indicator_type=indicator_type,
            indicator_value=orig_val,
            normalized_value=norm_val,
            threat_category=threat_category,
            classification=rep_data["classification"],
            severity=severity,
            confidence_score=confidence_score,
            reputation_score=rep_data["reputation_score"],
            source_organisation=source_organisation,
            created_by_user_id=created_by_user_id,
            description=description,
            verification_status=verification_status,
            sharing_status=sharing_status,
            first_observed=now,
            last_observed=now,
            expiration_timestamp=exp_dt,
            report_count=1,
            stix_id=f"indicator--{indicator_id}",
            created_at=now,
            updated_at=now,
        )
        db.add(indicator)

        # Primary source record
        src = CTIIndicatorSource(
            id=str(uuid.uuid4()),
            indicator_id=indicator_id,
            organisation_name=source_organisation,
            confidence_score=confidence_score,
            classification=rep_data["classification"],
            reported_at=now,
            context=description,
        )
        db.add(src)

        # If auto-share is active, immediately publish
        if auto_share:
            sharing_rec = CTISharingRecord(
                id=str(uuid.uuid4()),
                indicator_id=indicator_id,
                publishing_organisation=source_organisation,
                approved_by_user_id=created_by_user_id,
                published_at=now,
                status="active",
            )
            db.add(sharing_rec)

        await self.log_audit(
            db,
            organisation_name=source_organisation,
            action=CTIAuditAction.created.value if not auto_share else CTIAuditAction.published.value,
            user_email=user_email,
            indicator_id=indicator_id,
            indicator_value=orig_val,
            details={"sharing_status": sharing_status, "reputation_score": rep_data["reputation_score"]},
        )

        await db.commit()
        await db.refresh(indicator)
        return indicator

    # Alias for convenience in tests and external callers
    ingest_indicator = create_indicator

    async def approve_indicator(
        self,
        db: AsyncSession,
        indicator_id: str,
        approving_org: str,
        user_id: Optional[str] = None,
        user_email: Optional[str] = None,
    ) -> CTIIndicator:
        """Approve and publish a draft or pending indicator to the collaborative pool."""
        result = await db.execute(
            select(CTIIndicator).where(CTIIndicator.id == indicator_id)
        )
        ind = result.scalar_one_or_none()
        if not ind:
            raise ValueError(f"Indicator '{indicator_id}' not found.")

        # Check permissions: only originating org or admin can approve
        if ind.source_organisation != approving_org:
            raise PermissionError(f"Organisation '{approving_org}' is not authorized to publish this indicator.")

        policy = await self.get_or_create_policy(db, approving_org)
        if not policy.sharing_enabled:
            raise ValueError(f"Threat intelligence sharing is disabled for organisation '{approving_org}'.")

        now = datetime.now(timezone.utc)
        ind.sharing_status = SharingStatus.published.value
        ind.verification_status = VerificationStatus.verified.value
        ind.updated_at = now

        # Create or update sharing record
        rec_res = await db.execute(
            select(CTISharingRecord).where(CTISharingRecord.indicator_id == indicator_id)
        )
        sharing_rec = rec_res.scalar_one_or_none()
        if not sharing_rec:
            sharing_rec = CTISharingRecord(
                id=str(uuid.uuid4()),
                indicator_id=indicator_id,
                publishing_organisation=approving_org,
                approved_by_user_id=user_id,
                published_at=now,
                status="active",
            )
            db.add(sharing_rec)
        else:
            sharing_rec.status = "active"
            sharing_rec.published_at = now

        # Recalculate reputation with verified bonus
        src_res = await db.execute(
            select(CTIIndicatorSource).where(CTIIndicatorSource.indicator_id == indicator_id)
        )
        sources = src_res.scalars().all()
        rep_data = calculate_reputation_score(
            base_confidence=ind.confidence_score,
            unique_reporting_orgs=len(set(s.organisation_name for s in sources)),
            verification_status=ind.verification_status,
            last_observed=ind.last_observed,
            expiration_timestamp=ind.expiration_timestamp,
        )
        ind.reputation_score = rep_data["reputation_score"]
        ind.classification = rep_data["classification"]

        await self.log_audit(
            db,
            organisation_name=approving_org,
            action=CTIAuditAction.approved.value,
            user_email=user_email,
            indicator_id=ind.id,
            indicator_value=ind.indicator_value,
            details={"action": "published_to_collaborative_pool"},
        )
        await db.commit()
        await db.refresh(ind)
        return ind

    async def revoke_indicator(
        self,
        db: AsyncSession,
        indicator_id: str,
        revoking_org: str,
        reason: Optional[str] = None,
        user_id: Optional[str] = None,
        user_email: Optional[str] = None,
    ) -> CTIIndicator:
        """Revoke a previously published indicator."""
        result = await db.execute(
            select(CTIIndicator).where(CTIIndicator.id == indicator_id)
        )
        ind = result.scalar_one_or_none()
        if not ind:
            raise ValueError(f"Indicator '{indicator_id}' not found.")

        if ind.source_organisation != revoking_org:
            raise PermissionError(f"Organisation '{revoking_org}' is not authorized to revoke this indicator.")

        now = datetime.now(timezone.utc)
        ind.is_revoked = True
        ind.revoked_at = now
        ind.revoked_by_user_id = user_id
        ind.revocation_reason = reason or "Revoked by originating organisation."
        ind.sharing_status = SharingStatus.revoked.value
        ind.reputation_score = 0.0
        ind.classification = IndicatorClassification.benign.value
        ind.updated_at = now

        # Update sharing record
        rec_res = await db.execute(
            select(CTISharingRecord).where(CTISharingRecord.indicator_id == indicator_id)
        )
        sharing_rec = rec_res.scalar_one_or_none()
        if sharing_rec:
            sharing_rec.status = "revoked"

        await self.log_audit(
            db,
            organisation_name=revoking_org,
            action=CTIAuditAction.revoked.value,
            user_email=user_email,
            indicator_id=ind.id,
            indicator_value=ind.indicator_value,
            details={"reason": ind.revocation_reason},
        )
        await db.commit()
        await db.refresh(ind)
        return ind

    async def check_indicator(
        self,
        db: AsyncSession,
        value: str,
        indicator_type: Optional[str] = None,
        requesting_org: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Fast threat intelligence reputation lookup.
        Checks active published collaborative indicators or indicators owned by the requesting org.
        Does NOT visit or execute the target URL/file.
        """
        # Try normalization
        norm_val = value.strip().lower()
        if indicator_type:
            try:
                _, norm_val = normalize_indicator(indicator_type, value)
            except Exception:
                pass

        # Build query for matching:
        # Match if (normalized_value == norm_val or indicator_value == value)
        # AND not revoked
        # AND (sharing_status == 'published' OR source_organisation == requesting_org)
        q = select(CTIIndicator).where(
            and_(
                CTIIndicator.is_revoked == False,
                or_(
                    CTIIndicator.normalized_value == norm_val,
                    CTIIndicator.indicator_value == value.strip(),
                ),
            )
        )

        if indicator_type:
            q = q.where(CTIIndicator.indicator_type == indicator_type)

        if requesting_org:
            q = q.where(
                or_(
                    CTIIndicator.sharing_status == SharingStatus.published.value,
                    CTIIndicator.source_organisation == requesting_org,
                )
            )
        else:
            q = q.where(CTIIndicator.sharing_status == SharingStatus.published.value)

        q = q.options(selectinload(CTIIndicator.sources)).order_by(desc(CTIIndicator.reputation_score))
        result = await db.execute(q)
        matches = result.scalars().all()

        if not matches:
            return {
                "matched": False,
                "value": value,
                "reputation_score": 0.0,
                "classification": IndicatorClassification.benign.value,
                "confidence_level": "none",
                "matches": [],
            }

        top = matches[0]
        now = datetime.now(timezone.utc)
        # Ensure expiration_timestamp is timezone-aware before comparison
        exp_ts = top.expiration_timestamp
        if exp_ts is not None and exp_ts.tzinfo is None:
            exp_ts = exp_ts.replace(tzinfo=timezone.utc)
        is_expired = exp_ts is not None and now > exp_ts

        # Evidence payload
        sources = [s.organisation_name for s in top.sources]
        return {
            "matched": True,
            "indicator_id": top.id,
            "value": top.indicator_value,
            "indicator_type": top.indicator_type,
            "threat_category": top.threat_category,
            "classification": top.classification if not is_expired else "unknown",
            "severity": top.severity,
            "reputation_score": top.reputation_score if not is_expired else 10.0,
            "confidence_score": top.confidence_score,
            "source_organisation": top.source_organisation,
            "reporting_organisations": sources,
            "is_expired": is_expired,
            "is_shared": top.sharing_status == SharingStatus.published.value,
            "description": top.description,
            "last_observed": top.last_observed.isoformat() if top.last_observed else None,
        }

    async def record_match(
        self,
        db: AsyncSession,
        indicator_id: str,
        matched_entity_type: str,
        matched_value: str,
        action_taken: str = "quarantined",
        matched_entity_id: Optional[str] = None,
        source_context: Optional[str] = None,
    ) -> CTIIndicatorMatch:
        """Records a detection engine match against a CTI indicator."""
        match_rec = CTIIndicatorMatch(
            id=str(uuid.uuid4()),
            indicator_id=indicator_id,
            matched_entity_type=matched_entity_type,
            matched_entity_id=matched_entity_id,
            matched_value=matched_value,
            source_context=source_context,
            action_taken=action_taken,
            detected_at=datetime.now(timezone.utc),
        )
        db.add(match_rec)
        await db.commit()
        return match_rec

    async def get_indicators(
        self,
        db: AsyncSession,
        organisation_name: Optional[str] = None,
        indicator_type: Optional[str] = None,
        threat_category: Optional[str] = None,
        severity: Optional[str] = None,
        classification: Optional[str] = None,
        sharing_status: Optional[str] = None,
        search: Optional[str] = None,
        skip: int = 0,
        limit: int = 50,
    ) -> Tuple[List[CTIIndicator], int]:
        """Fetch indicators with comprehensive filters and organisation boundary."""
        q = select(CTIIndicator)

        # Organisation filter: see own indicators OR published shared indicators
        if organisation_name:
            q = q.where(
                or_(
                    CTIIndicator.source_organisation == organisation_name,
                    CTIIndicator.sharing_status == SharingStatus.published.value,
                )
            )

        if indicator_type:
            q = q.where(CTIIndicator.indicator_type == indicator_type)
        if threat_category:
            q = q.where(CTIIndicator.threat_category == threat_category)
        if severity:
            q = q.where(CTIIndicator.severity == severity)
        if classification:
            q = q.where(CTIIndicator.classification == classification)
        if sharing_status:
            q = q.where(CTIIndicator.sharing_status == sharing_status)
        if search:
            search_pattern = f"%{search.strip()}%"
            q = q.where(
                or_(
                    CTIIndicator.indicator_value.ilike(search_pattern),
                    CTIIndicator.description.ilike(search_pattern),
                    CTIIndicator.source_organisation.ilike(search_pattern),
                )
            )

        # Count total
        count_q = select(func.count()).select_from(q.subquery())
        total = (await db.execute(count_q)).scalar() or 0

        # Execute pagination
        q = q.options(selectinload(CTIIndicator.sources)).order_by(desc(CTIIndicator.last_observed)).offset(skip).limit(limit)
        result = await db.execute(q)
        return result.scalars().all(), total

    async def get_shared_intelligence(
        self, db: AsyncSession, skip: int = 0, limit: int = 50
    ) -> Tuple[List[CTIIndicator], int]:
        """Get all indicators published to the collaborative threat intelligence pool."""
        q = select(CTIIndicator).where(
            and_(
                CTIIndicator.sharing_status == SharingStatus.published.value,
                CTIIndicator.is_revoked == False,
            )
        )
        total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar() or 0
        q = q.options(selectinload(CTIIndicator.sources)).order_by(desc(CTIIndicator.last_observed)).offset(skip).limit(limit)
        result = await db.execute(q)
        return result.scalars().all(), total

    async def get_received_intelligence(
        self, db: AsyncSession, recipient_org: str, skip: int = 0, limit: int = 50
    ) -> Tuple[List[CTIIndicator], int]:
        """Get indicators published by other organisations and received by recipient_org."""
        q = select(CTIIndicator).where(
            and_(
                CTIIndicator.sharing_status == SharingStatus.published.value,
                CTIIndicator.source_organisation != recipient_org,
                CTIIndicator.is_revoked == False,
            )
        )
        total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar() or 0
        q = q.options(selectinload(CTIIndicator.sources)).order_by(desc(CTIIndicator.last_observed)).offset(skip).limit(limit)
        result = await db.execute(q)
        return result.scalars().all(), total

    async def get_statistics(
        self, db: AsyncSession, organisation_name: Optional[str] = None
    ) -> Dict[str, Any]:
        """Generate real-time metrics for CTI dashboard."""
        now = datetime.now(timezone.utc)

        # Base query with org visibility
        base_cond = True
        if organisation_name:
            base_cond = or_(
                CTIIndicator.source_organisation == organisation_name,
                CTIIndicator.sharing_status == SharingStatus.published.value,
            )

        total_q = select(func.count(CTIIndicator.id)).where(base_cond)
        total = (await db.execute(total_q)).scalar() or 0

        malicious_q = select(func.count(CTIIndicator.id)).where(
            and_(base_cond, CTIIndicator.classification == IndicatorClassification.malicious.value, CTIIndicator.is_revoked == False)
        )
        malicious = (await db.execute(malicious_q)).scalar() or 0

        suspicious_q = select(func.count(CTIIndicator.id)).where(
            and_(base_cond, CTIIndicator.classification == IndicatorClassification.suspicious.value, CTIIndicator.is_revoked == False)
        )
        suspicious = (await db.execute(suspicious_q)).scalar() or 0

        benign_q = select(func.count(CTIIndicator.id)).where(
            and_(base_cond, CTIIndicator.classification == IndicatorClassification.benign.value, CTIIndicator.is_revoked == False)
        )
        benign = (await db.execute(benign_q)).scalar() or 0

        shared_q = select(func.count(CTIIndicator.id)).where(
            and_(CTIIndicator.sharing_status == SharingStatus.published.value, CTIIndicator.is_revoked == False)
        )
        shared = (await db.execute(shared_q)).scalar() or 0

        received_count = 0
        if organisation_name:
            rec_q = select(func.count(CTIIndicator.id)).where(
                and_(
                    CTIIndicator.sharing_status == SharingStatus.published.value,
                    CTIIndicator.source_organisation != organisation_name,
                    CTIIndicator.is_revoked == False,
                )
            )
            received_count = (await db.execute(rec_q)).scalar() or 0

        expired_q = select(func.count(CTIIndicator.id)).where(
            and_(
                base_cond,
                CTIIndicator.expiration_timestamp != None,
                CTIIndicator.expiration_timestamp < now,
            )
        )
        expired = (await db.execute(expired_q)).scalar() or 0

        # Unique reporting organisations
        org_q = select(func.count(func.distinct(CTIIndicator.source_organisation)))
        org_count = (await db.execute(org_q)).scalar() or 0

        # Indicator matches count
        match_count = (await db.execute(select(func.count(CTIIndicatorMatch.id)))).scalar() or 0

        return {
            "total_indicators": total,
            "malicious_indicators": malicious,
            "suspicious_indicators": suspicious,
            "benign_indicators": benign,
            "shared_indicators": shared,
            "received_indicators": received_count,
            "expired_indicators": expired,
            "participating_organisations": max(3, org_count),
            "total_matches_detected": match_count,
        }

    async def get_participating_organisations(self, db: AsyncSession) -> List[Dict[str, Any]]:
        """List participating collaborative organisations and their public sharing metrics."""
        # Query distinct org names from indicators and policies
        org_names_q = select(func.distinct(CTIIndicator.source_organisation))
        orgs = list((await db.execute(org_names_q)).scalars().all())

        for default_org in SIMULATED_ORGS:
            if default_org not in orgs:
                orgs.append(default_org)

        results = []
        for org in sorted(orgs):
            # Shared count
            shared_cnt = (
                await db.execute(
                    select(func.count(CTIIndicator.id)).where(
                        and_(
                            CTIIndicator.source_organisation == org,
                            CTIIndicator.sharing_status == SharingStatus.published.value,
                        )
                    )
                )
            ).scalar() or 0

            policy = await self.get_or_create_policy(db, org)
            results.append({
                "organisation_name": org,
                "sharing_enabled": policy.sharing_enabled,
                "auto_share_enabled": policy.auto_share_enabled,
                "published_count": shared_cnt,
                "status": "active" if policy.sharing_enabled else "paused",
            })
        return results

    async def export_stix_bundle(
        self, db: AsyncSession, only_published: bool = True
    ) -> Dict[str, Any]:
        """Exports approved/published indicators as a STIX 2.1 JSON bundle."""
        q = select(CTIIndicator).where(CTIIndicator.is_revoked == False)
        if only_published:
            q = q.where(CTIIndicator.sharing_status == SharingStatus.published.value)

        result = await db.execute(q)
        indicators = result.scalars().all()
        return create_stix_bundle(indicators)

    async def import_stix_bundle(
        self,
        db: AsyncSession,
        stix_data: Dict[str, Any],
        importing_org: str,
        user_email: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Parses and ingests STIX 2.1 JSON indicators safely.
        Rejects malformed input without uploading raw artifacts.
        """
        parsed_indicators = parse_stix_bundle(stix_data)

        created_count = 0
        updated_count = 0
        for item in parsed_indicators:
            res = await self.create_indicator(
                db=db,
                indicator_type=item["indicator_type"],
                indicator_value=item["indicator_value"],
                source_organisation=item.get("source_organisation") or importing_org,
                threat_category=item.get("threat_category", ThreatCategory.phishing.value),
                confidence_score=item.get("confidence_score", 60.0),
                severity=item.get("severity", SeverityLevel.medium.value),
                description=item.get("description", "Imported via STIX 2.1 feed"),
                verification_status=VerificationStatus.verified.value,
                user_email=user_email,
            )
            if res.report_count > 1:
                updated_count += 1
            else:
                created_count += 1

        await self.log_audit(
            db,
            organisation_name=importing_org,
            action=CTIAuditAction.imported.value,
            user_email=user_email,
            details={"imported_total": len(parsed_indicators), "created": created_count, "updated": updated_count},
        )
        await db.commit()

        return {
            "total_processed": len(parsed_indicators),
            "created": created_count,
            "updated": updated_count,
            "message": f"Successfully ingested {len(parsed_indicators)} STIX 2.1 indicator(s).",
        }


# Module singleton
cti_service = CTIService()
