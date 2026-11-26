"""
Background Mailbox Monitoring Worker
Periodically polls connected mailboxes where auto_sync_enabled=True,
executes incremental sync, submits new messages to the phishing detection engine,
and handles API rate limits with exponential backoff without blocking FastAPI.
"""
import asyncio
import logging
import os
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy import select
from app.database.session import AsyncSessionLocal
from app.models.integration import EmailIntegration
from app.services.integrations.integration_manager import sync_mailbox_integration
from app.core.config import settings

logger = logging.getLogger(__name__)

_worker_task: Optional[asyncio.Task] = None
_stop_event = asyncio.Event()


async def _run_worker_loop():
    """Main background loop polling active accounts."""
    logger.info("Starting Mailbox Automatic Sync Worker (interval: %ss)...", settings.EMAIL_SYNC_INTERVAL)

    while not _stop_event.is_set():
        try:
            if not getattr(settings, "EMAIL_AUTO_SCAN_ENABLED", True):
                await asyncio.sleep(10)
                continue

            async with AsyncSessionLocal() as db:
                # Find connected accounts with auto-sync enabled
                stmt = select(EmailIntegration).where(
                    EmailIntegration.status == "connected",
                    EmailIntegration.auto_sync_enabled == True,
                )
                res = await db.execute(stmt)
                accounts = res.scalars().all()

                now = datetime.now(timezone.utc)
                for account in accounts:
                    if _stop_event.is_set():
                        break

                    interval_sec = account.sync_interval_seconds or settings.EMAIL_SYNC_INTERVAL or 60
                    last_sync = account.last_synced_at

                    # Check if due for sync
                    if not last_sync or (now - last_sync >= timedelta(seconds=interval_sec)):
                        logger.info("Executing scheduled sync for %s (%s)", account.mailbox_email, account.provider)
                        try:
                            await sync_mailbox_integration(
                                db=db,
                                integration=account,
                                max_messages=20,
                                sync_trigger="scheduled",
                            )
                        except Exception as acc_err:
                            logger.error("Worker error syncing %s: %s", account.mailbox_email, acc_err)

                # Automatically poll and ingest Mailpit test emails if Mailpit is running
                try:
                    from app.services.gateway_service import sync_all_mailpit_messages
                    await sync_all_mailpit_messages(db=db, limit=20, actor="background_sync")
                except Exception as mp_err:
                    logger.debug("Mailpit background polling skipped or unreachable: %s", mp_err)

        except asyncio.CancelledError:
            logger.info("Mailbox Sync Worker task cancelled.")
            break
        except (OSError, ConnectionRefusedError) as conn_err:
            logger.warning(
                "Mailbox Sync Worker could not connect to database (%s). Ensure PostgreSQL is running on port 5432. Retrying in %ss...",
                conn_err,
                min(getattr(settings, "EMAIL_SYNC_INTERVAL", 60), 60),
            )
        except Exception as exc:
            logger.error("Unhandled error in Mailbox Sync Worker: %s", exc, exc_info=True)

        # Sleep before next cycle (checking stop event every 2 seconds)
        sleep_duration = min(getattr(settings, "EMAIL_SYNC_INTERVAL", 60), 60)
        for _ in range(max(1, sleep_duration // 2)):
            if _stop_event.is_set():
                break
            await asyncio.sleep(2)

    logger.info("Mailbox Automatic Sync Worker stopped.")


def start_sync_worker():
    """Start the background monitoring worker task."""
    global _worker_task, _stop_event
    if os.getenv("TESTING") == "1":
        logger.info("TESTING mode active; sync worker not started.")
        return
    _stop_event.clear()
    if _worker_task is None or _worker_task.done():
        _worker_task = asyncio.create_task(_run_worker_loop())


def stop_sync_worker():
    """Signal the background worker to gracefully terminate."""
    global _stop_event, _worker_task
    _stop_event.set()
    if _worker_task and not _worker_task.done():
        _worker_task.cancel()
