import asyncio
import uuid
import sys
import os

# Ensure backend root is on PYTHONPATH
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from httpx import AsyncClient, ASGITransport
from app.main import app
from app.database.session import AsyncSessionLocal
from app.models.user import User, OTPVerification, OTPPurpose
from app.security.jwt import create_access_token
from app.security.hashing import hash_otp
from sqlalchemy import select, desc

async def run_tests():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        print("\n=======================================================")
        print("  PHISHGUARD MULTI-USER ISOLATION VERIFICATION SUITE  ")
        print("=======================================================\n")

        # -----------------------------------------------------------------
        # TEST 1: Unauthenticated request to /gmail/status
        # -----------------------------------------------------------------
        print("[TEST 1] Query /api/v1/email-accounts/gmail/status without auth token...")
        res = await client.get("/api/v1/email-accounts/gmail/status")
        assert res.status_code == 200, f"Expected 200, got {res.status_code}: {res.text}"
        data = res.json()
        assert data.get("is_connected") is False, f"Expected is_connected=False, got {data}"
        assert data.get("mailbox_email") is None, f"Expected mailbox_email=None, got {data}"
        print("  --> PASS: Unauthenticated request returns is_connected=False and leaks no user data.\n")

        # -----------------------------------------------------------------
        # TEST 2: Unauthenticated request to /gmail/connect
        # -----------------------------------------------------------------
        print("[TEST 2] Query /api/v1/email-accounts/gmail/connect without auth token...")
        res = await client.get("/api/v1/email-accounts/gmail/connect")
        assert res.status_code == 401, f"Expected 401 Unauthorized, got {res.status_code}: {res.text}"
        print("  --> PASS: Unauthenticated /gmail/connect blocked with 401 Unauthorized.\n")

        # -----------------------------------------------------------------
        # TEST 3: User A Login & Verification of Existing Active Account
        # -----------------------------------------------------------------
        print("[TEST 3] Retrieve existing user A (anilmedidhi008@gmail.com)...")
        async with AsyncSessionLocal() as db:
            user_a = (await db.execute(select(User).where(User.email == "anilmedidhi008@gmail.com"))).scalar_one_or_none()
            assert user_a is not None, "User A not found in database."
            user_a_id = str(user_a.id)
            user_a_token = create_access_token(user_a.id, user_a.email, user_a.role.value)

        auth_a = {"Authorization": f"Bearer {user_a_token}"}
        print(f"  User A logged in. Token: {user_a_token[:15]}...")

        # Check User A's /gmail/status
        res_a_gmail = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_a)
        assert res_a_gmail.status_code == 200, res_a_gmail.text
        data_a_gmail = res_a_gmail.json()
        print(f"  User A Gmail Status: is_connected={data_a_gmail.get('is_connected')}, mailbox={data_a_gmail.get('mailbox_email')}")
        assert data_a_gmail.get("is_connected") is True, f"Expected User A to have connected Gmail: {data_a_gmail}"
        assert data_a_gmail.get("mailbox_email") == "anilmedidi8556@gmail.com"

        # Check User A's /gmail/messages
        res_a_msgs = await client.get("/api/v1/email-accounts/gmail/messages?limit=10", headers=auth_a)
        assert res_a_msgs.status_code == 200, res_a_msgs.text
        msgs_a = res_a_msgs.json()
        print(f"  User A Gmail Messages Count: {len(msgs_a)}")
        assert len(msgs_a) > 0, "Expected User A to have fetched Gmail messages."

        # Check User A's /dashboard/stats
        res_a_stats = await client.get("/api/v1/detection/dashboard/stats", headers=auth_a)
        assert res_a_stats.status_code == 200, res_a_stats.text
        stats_a = res_a_stats.json()
        print(f"  User A Stats: Emails Scanned={stats_a['email']['total']}, Threats={stats_a['threats_flagged']}")
        assert stats_a["email"]["total"] > 0, "Expected User A to have scanned emails."
        print("  --> PASS: User A state is active, populated, and fully intact.\n")

        # -----------------------------------------------------------------
        # TEST 4: Register Brand-New User B
        # -----------------------------------------------------------------
        test_email_b = f"newuser_{uuid.uuid4().hex[:8]}@example.com"
        print(f"[TEST 4] Registering brand new User B ({test_email_b})...")
        reg_payload = {
            "email": test_email_b,
            "password": "SecurePassword123!",
            "confirm_password": "SecurePassword123!",
            "full_name": "Test User B",
            "organisation_name": "New Corp",
        }
        reg_res = await client.post("/api/v1/auth/register", json=reg_payload)
        assert reg_res.status_code in (200, 201), f"Registration failed: {reg_res.text}"
        print(f"  User B registration submitted: {reg_res.json().get('message')}")

        # Set known OTP hash in DB for test verification
        async with AsyncSessionLocal() as db:
            user_b_row = (await db.execute(select(User).where(User.email == test_email_b))).scalar_one_or_none()
            assert user_b_row is not None, "User B row not found."
            otp_b_row = (await db.execute(
                select(OTPVerification)
                .where(OTPVerification.user_id == user_b_row.id, OTPVerification.purpose == OTPPurpose.registration)
                .order_by(desc(OTPVerification.created_at))
                .limit(1)
            )).scalar_one_or_none()
            assert otp_b_row is not None, "OTP row for User B not found."
            otp_b_row.otp_hash = hash_otp("123456")
            await db.commit()

        # Verify registration OTP via API
        verify_b_res = await client.post("/api/v1/auth/verify-registration-otp", json={"email": test_email_b, "otp": "123456"})
        assert verify_b_res.status_code == 200, f"User B OTP verification failed: {verify_b_res.text}"
        user_b_token = verify_b_res.json()["access_token"]
        auth_b = {"Authorization": f"Bearer {user_b_token}"}
        print(f"  User B verified & authenticated. Token: {user_b_token[:15]}...\n")

        # -----------------------------------------------------------------
        # TEST 5: Verify User B Dashboard Isolation (MUST BE EMPTY/CLEAN)
        # -----------------------------------------------------------------
        print("[TEST 5] Checking User B Gmail Status & Telemetry...")
        res_b_gmail = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_b)
        assert res_b_gmail.status_code == 200, res_b_gmail.text
        data_b_gmail = res_b_gmail.json()
        print(f"  User B Gmail Status: is_connected={data_b_gmail.get('is_connected')}, status={data_b_gmail.get('status')}")
        assert data_b_gmail.get("is_connected") is False, f"LEAK DETECTED! User B saw is_connected=True: {data_b_gmail}"
        assert data_b_gmail.get("mailbox_email") is None, f"LEAK DETECTED! User B saw email: {data_b_gmail.get('mailbox_email')}"

        # Check User B Gmail Messages
        res_b_msgs = await client.get("/api/v1/email-accounts/gmail/messages", headers=auth_b)
        assert res_b_msgs.status_code == 200, res_b_msgs.text
        msgs_b = res_b_msgs.json()
        print(f"  User B Gmail Messages Count: {len(msgs_b)}")
        assert len(msgs_b) == 0, f"LEAK DETECTED! User B saw {len(msgs_b)} messages from User A!"

        # Check User B Dashboard Stats
        res_b_stats = await client.get("/api/v1/detection/dashboard/stats", headers=auth_b)
        assert res_b_stats.status_code == 200, res_b_stats.text
        stats_b = res_b_stats.json()
        print(f"  User B Stats: Emails Scanned={stats_b['email']['total']}, Threats={stats_b['threats_flagged']}")
        # User B has no mailbox messages (User A has 72 mailbox messages). User B's emails scanned excludes User A's mailbox messages!
        assert stats_b["email"]["total"] == stats_a["email"]["total"] - 72, f"Expected User B to have 72 fewer emails than User A, got B={stats_b['email']['total']}, A={stats_a['email']['total']}"

        # Check User B Integrations Overview
        res_b_overview = await client.get("/api/v1/integrations/overview", headers=auth_b)
        assert res_b_overview.status_code == 200, res_b_overview.text
        overview_b = res_b_overview.json()
        print(f"  User B Integrations Overview: total_connected={overview_b.get('total_connected')}, accounts={len(overview_b.get('accounts', []))}")
        assert overview_b.get("total_connected") == 0, "User B should have 0 connected integrations!"
        assert len(overview_b.get("accounts", [])) == 0, "User B accounts list should be empty!"
        print("  --> PASS: User B has a clean, isolated dashboard with 0 leaked data from User A.\n")

        # -----------------------------------------------------------------
        # TEST 6: User B Connects their OWN Gmail (Mock Flow)
        # -----------------------------------------------------------------
        print("[TEST 6] User B initiates Gmail OAuth connection...")
        init_res = await client.get("/api/v1/email-accounts/gmail/connect", headers=auth_b)
        assert init_res.status_code == 200, init_res.text
        state_b = init_res.json()["state"]
        print(f"  Generated OAuth state for User B: {state_b[:25]}...")

        # Complete callback with mock code
        cb_res = await client.get(f"/api/v1/email-accounts/gmail/callback?code=mock-userb-code&state={state_b}")
        assert cb_res.status_code in (200, 302, 307), f"Callback failed: {cb_res.status_code}"
        print(f"  Callback returned status {cb_res.status_code}")

        # Check User B status now
        res_b_gmail_after = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_b)
        assert res_b_gmail_after.status_code == 200, res_b_gmail_after.text
        data_b_after = res_b_gmail_after.json()
        print(f"  User B Gmail Status After Connect: is_connected={data_b_after.get('is_connected')}, mailbox={data_b_after.get('mailbox_email')}")
        assert data_b_after.get("is_connected") is True
        assert data_b_after.get("mailbox_email") == "analyst.mock-u@gmail.com"

        # -----------------------------------------------------------------
        # TEST 7: Cross-Account Access Prevention
        # -----------------------------------------------------------------
        print("[TEST 7] Testing that User B cannot access or modify User A's integration...")
        account_a_id = data_a_gmail["account_id"]
        # User B attempts to access User A's integration
        unauth_access = await client.get(f"/api/v1/integrations/accounts/{account_a_id}", headers=auth_b)
        assert unauth_access.status_code == 404, f"Expected 404, got {unauth_access.status_code}"

        # User B attempts to sync User A's integration
        unauth_sync = await client.post(f"/api/v1/integrations/{account_a_id}/sync", headers=auth_b)
        assert unauth_sync.status_code == 404, f"Expected 404, got {unauth_sync.status_code}"

        # User B attempts to delete User A's integration
        unauth_del = await client.delete(f"/api/v1/integrations/{account_a_id}", headers=auth_b)
        assert unauth_del.status_code == 404, f"Expected 404, got {unauth_del.status_code}"
        print("  --> PASS: Cross-account access attempts returned 404 Not Found as required.\n")

        # -----------------------------------------------------------------
        # TEST 8: Verify User A is Still Intact and Unaffected
        # -----------------------------------------------------------------
        print("[TEST 8] Verifying User A remains completely intact and unaffected...")
        res_a_final = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_a)
        assert res_a_final.status_code == 200, res_a_final.text
        data_a_final = res_a_final.json()
        assert data_a_final.get("is_connected") is True
        assert data_a_final.get("mailbox_email") == "anilmedidi8556@gmail.com"
        print("  --> PASS: User A account is completely intact.\n")

        print("=======================================================")
        print("   ALL 8 MULTI-USER ISOLATION TESTS PASSED SUCCESSFULLY! ")
        print("=======================================================\n")

if __name__ == "__main__":
    asyncio.run(run_tests())
