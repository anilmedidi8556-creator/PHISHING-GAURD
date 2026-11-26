import asyncio
import sys
import uuid
from datetime import datetime, timezone

sys.path.insert(0, r"C:\Users\anilm\Downloads\PROJECT1\backend")
from app.database.session import AsyncSessionLocal
from app.api.v1.detection import get_dashboard_stats
from app.services.gateway_service import ingest_raw_email

async def run_6_cases():
    print("=" * 60)
    print("PHISHGUARD TELEMETRY 6-CASE VERIFICATION TEST SUITE")
    print("=" * 60)

    async with AsyncSessionLocal() as db:
        # Initial baseline
        initial_stats = await get_dashboard_stats(db=db, current_user=None)
        print(f"\n[BASELINE STATS]")
        print(f"Emails Scanned: {initial_stats['email']['total']} (Safe: {initial_stats['email']['safe']}, Suspicious: {initial_stats['email']['suspicious']}, Malicious: {initial_stats['email']['malicious']})")
        print(f"URLs Analyzed: {initial_stats['url']['total']} (Safe: {initial_stats['url']['safe']}, Suspicious: {initial_stats['url']['suspicious']}, Malicious: {initial_stats['url']['malicious']})")
        print(f"Attachments Inspected: {initial_stats['attachment']['total']} (Safe: {initial_stats['attachment']['safe']}, Suspicious: {initial_stats['attachment']['suspicious']}, Malicious: {initial_stats['attachment']['malicious']})")
        print(f"Threats Flagged: {initial_stats['threats_flagged']}")

        # -------------------------------------------------------------
        # CASE 1: Fetch and scan a normal email
        # -------------------------------------------------------------
        print("\n--- CASE 1: Ingest and scan a normal email ---")
        msg_id_1 = f"test-normal-{uuid.uuid4().hex[:8]}@phishguard.test"
        raw_email_1 = (
            f"From: alice@example.com\r\n"
            f"To: bob@example.com\r\n"
            f"Subject: Project Status Sync for Today\r\n"
            f"Message-ID: <{msg_id_1}>\r\n"
            f"Date: Wed, 25 Nov 2026 10:00:00 +0000\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            f"Hi Bob, just sending over the quick daily project status update. Everything is on schedule.\r\n"
        ).encode("utf-8")

        res_1 = await ingest_raw_email(raw_bytes=raw_email_1, source="mailpit", db=db, actor="test_runner")
        await db.commit()

        stats_1 = await get_dashboard_stats(db=db, current_user=None)
        print(f"Result: Ingested ID={res_1.get('email_id')}, Status={res_1.get('status')}")
        print(f"Emails Scanned: {stats_1['email']['total']} (Δ: +{stats_1['email']['total'] - initial_stats['email']['total']})")
        assert stats_1['email']['total'] == initial_stats['email']['total'] + 1, "Case 1 failed: Emails Scanned did not increment by 1"
        assert stats_1['email']['safe'] == initial_stats['email']['safe'] + 1, "Case 1 failed: Safe emails did not increment by 1"
        print(">>> CASE 1 PASSED: Normal email scanned and counted as Safe.")

        # -------------------------------------------------------------
        # CASE 2: Fetch and scan an email containing URLs
        # -------------------------------------------------------------
        print("\n--- CASE 2: Ingest and scan an email containing URLs ---")
        msg_id_2 = f"test-urls-{uuid.uuid4().hex[:8]}@phishguard.test"
        raw_email_2 = (
            f"From: newsletter@techdigest.org\r\n"
            f"To: user@phishguard.test\r\n"
            f"Subject: Today's Tech Links & Documentation\r\n"
            f"Message-ID: <{msg_id_2}>\r\n"
            f"Date: Wed, 25 Nov 2026 10:05:00 +0000\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            f"Check out our new documentation at https://python.org and also search reference at https://wikipedia.org for details.\r\n"
        ).encode("utf-8")

        res_2 = await ingest_raw_email(raw_bytes=raw_email_2, source="mailpit", db=db, actor="test_runner")
        await db.commit()

        stats_2 = await get_dashboard_stats(db=db, current_user=None)
        urls_diff = stats_2['url']['total'] - stats_1['url']['total']
        print(f"Result: Ingested ID={res_2.get('email_id')}, Status={res_2.get('status')}")
        print(f"URLs Analyzed: {stats_2['url']['total']} (Δ: +{urls_diff})")
        assert urls_diff >= 2, f"Case 2 failed: Expected at least 2 URLs analyzed, got {urls_diff}"
        assert stats_2['email']['total'] == stats_1['email']['total'] + 1, "Case 2 failed: Emails Scanned did not increment"
        print(f">>> CASE 2 PASSED: Email with URLs analyzed (+{urls_diff} URLs).")

        # -------------------------------------------------------------
        # CASE 3: Fetch and scan an email containing an attachment
        # -------------------------------------------------------------
        print("\n--- CASE 3: Ingest an email containing an attachment ---")
        msg_id_3 = f"test-att-{uuid.uuid4().hex[:8]}@phishguard.test"
        boundary = "BOUNDARY_12345"
        raw_email_3 = (
            f"From: accountant@financecorp.com\r\n"
            f"To: user@phishguard.test\r\n"
            f"Subject: Monthly Financial Report Attachment\r\n"
            f"Message-ID: <{msg_id_3}>\r\n"
            f"Date: Wed, 25 Nov 2026 10:10:00 +0000\r\n"
            f"MIME-Version: 1.0\r\n"
            f"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
            f"--{boundary}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            f"Attached is the monthly report.\r\n\r\n"
            f"--{boundary}\r\n"
            f"Content-Type: text/plain; name=\"report.txt\"\r\n"
            f"Content-Disposition: attachment; filename=\"report.txt\"\r\n\r\n"
            f"Monthly revenue: $500,000. Expenses: $300,000. Net: $200,000.\r\n\r\n"
            f"--{boundary}--\r\n"
        ).encode("utf-8")

        res_3 = await ingest_raw_email(raw_bytes=raw_email_3, source="mailpit", db=db, actor="test_runner")
        await db.commit()

        stats_3 = await get_dashboard_stats(db=db, current_user=None)
        att_diff = stats_3['attachment']['total'] - stats_2['attachment']['total']
        print(f"Result: Ingested ID={res_3.get('email_id')}, Status={res_3.get('status')}")
        print(f"Attachments Inspected: {stats_3['attachment']['total']} (Δ: +{att_diff})")
        assert att_diff >= 1, f"Case 3 failed: Expected at least 1 attachment inspected, got {att_diff}"
        assert stats_3['email']['total'] == stats_2['email']['total'] + 1, "Case 3 failed: Emails Scanned did not increment"
        print(f">>> CASE 3 PASSED: Attachment inspected (+{att_diff} attachment).")

        # -------------------------------------------------------------
        # CASE 4: Scan a malicious test email
        # -------------------------------------------------------------
        print("\n--- CASE 4: Ingest and scan a malicious test email ---")
        msg_id_4 = f"test-malicious-{uuid.uuid4().hex[:8]}@phishguard.test"
        raw_email_4 = (
            f"From: security-alert@paypal-account-verify-support.tk\r\n"
            f"To: user@phishguard.test\r\n"
            f"Subject: URGENT: Your PayPal Account Has Been Suspended! Verify Password Immediately\r\n"
            f"Message-ID: <{msg_id_4}>\r\n"
            f"Date: Wed, 25 Nov 2026 10:15:00 +0000\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            f"Dear customer, unauthorized login detected. Enter your banking credentials and password immediately at http://paypal.com.account-update.tk/login to restore access within 24 hours.\r\n"
        ).encode("utf-8")

        res_4 = await ingest_raw_email(raw_bytes=raw_email_4, source="mailpit", db=db, actor="test_runner")
        await db.commit()

        stats_4 = await get_dashboard_stats(db=db, current_user=None)
        threats_diff = stats_4['threats_flagged'] - stats_3['threats_flagged']
        mal_emails_diff = stats_4['email']['malicious'] - stats_3['email']['malicious']
        print(f"Result: Ingested ID={res_4.get('email_id')}, Status={res_4.get('status')}")
        print(f"Threats Flagged: {stats_4['threats_flagged']} (Δ: +{threats_diff})")
        print(f"Malicious Emails: {stats_4['email']['malicious']} (Δ: +{mal_emails_diff})")
        assert threats_diff >= 1, f"Case 4 failed: Expected Threats Flagged to increment, got {threats_diff}"
        assert mal_emails_diff >= 1, f"Case 4 failed: Expected Malicious emails to increment, got {mal_emails_diff}"
        print(f">>> CASE 4 PASSED: Malicious email flagged as threat (+{threats_diff} threat).")

        # -------------------------------------------------------------
        # CASE 5: Synchronize the exact same email twice (Duplicate Prevention)
        # -------------------------------------------------------------
        print("\n--- CASE 5: Synchronize duplicate email (Duplicate Prevention) ---")
        res_5 = await ingest_raw_email(raw_bytes=raw_email_4, source="mailpit", db=db, actor="test_runner")
        await db.commit()

        stats_5 = await get_dashboard_stats(db=db, current_user=None)
        print(f"Result: Ingested Status={res_5.get('status')}")
        assert res_5.get("status") == "duplicate", "Case 5 failed: Email was not detected as duplicate"
        assert stats_5['email']['total'] == stats_4['email']['total'], f"Case 5 failed: Emails Scanned changed ({stats_5['email']['total']} vs {stats_4['email']['total']})"
        assert stats_5['url']['total'] == stats_4['url']['total'], f"Case 5 failed: URLs Analyzed changed"
        assert stats_5['attachment']['total'] == stats_4['attachment']['total'], f"Case 5 failed: Attachments Inspected changed"
        assert stats_5['threats_flagged'] == stats_4['threats_flagged'], f"Case 5 failed: Threats Flagged changed"
        print(">>> CASE 5 PASSED: Duplicate email correctly recognized, counters remained unchanged (Zero Inflation).")

        # -------------------------------------------------------------
        # CASE 6: Refresh the dashboard and verify counter persistence
        # -------------------------------------------------------------
        print("\n--- CASE 6: Refresh dashboard and verify counter persistence ---")
        stats_6a = await get_dashboard_stats(db=db, current_user=None)
        await asyncio.sleep(0.5)
        stats_6b = await get_dashboard_stats(db=db, current_user=None)

        assert stats_6a['email']['total'] == stats_6b['email']['total'] == stats_5['email']['total']
        assert stats_6a['url']['total'] == stats_6b['url']['total'] == stats_5['url']['total']
        assert stats_6a['attachment']['total'] == stats_6b['attachment']['total'] == stats_5['attachment']['total']
        assert stats_6a['threats_flagged'] == stats_6b['threats_flagged'] == stats_5['threats_flagged']

        print(f"\n[FINAL VERIFIED COUNTERS]")
        print(f"Emails Scanned:        {stats_6b['email']['total']} (Safe: {stats_6b['email']['safe']}, Suspicious: {stats_6b['email']['suspicious']}, Malicious: {stats_6b['email']['malicious']})")
        print(f"URLs Analyzed:         {stats_6b['url']['total']} (Safe: {stats_6b['url']['safe']}, Suspicious: {stats_6b['url']['suspicious']}, Malicious: {stats_6b['url']['malicious']})")
        print(f"Attachments Inspected: {stats_6b['attachment']['total']} (Safe: {stats_6b['attachment']['safe']}, Suspicious: {stats_6b['attachment']['suspicious']}, Malicious: {stats_6b['attachment']['malicious']})")
        print(f"Threats Flagged:       {stats_6b['threats_flagged']}")
        print("\n>>> CASE 6 PASSED: Dashboard refresh verified, counters are persistent and accurate across queries.")
        print("=" * 60)
        print("ALL 6 TELEMETRY CASES PASSED SUCCESSFULLY!")
        print("=" * 60)

asyncio.run(run_6_cases())
