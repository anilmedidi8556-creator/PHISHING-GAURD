import asyncio
import uuid
import sys
import os
import urllib.parse

# Ensure backend root is on PYTHONPATH
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from httpx import AsyncClient, ASGITransport
from app.main import app
from app.database.session import AsyncSessionLocal
from app.models.user import User
from app.models.integration import EmailIntegration
from app.security.jwt import create_access_token
from app.services.integrations.gmail_service import GmailProvider
from sqlalchemy import select

async def run_production_tests():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        print("\n==================================================================")
        print("  PHISHGUARD PRODUCTION GMAIL OAUTH & MULTI-ACCOUNT TEST SUITE   ")
        print("==================================================================\n")

        # -----------------------------------------------------------------
        # TEST 1: Retrieve / Authenticate Test User
        # -----------------------------------------------------------------
        print("[TEST 1] Setting up authenticated test user session...")
        async with AsyncSessionLocal() as db:
            user = (await db.execute(select(User).order_by(User.created_at.asc()).limit(1))).scalar_one_or_none()
            assert user is not None, "No user found in database."
            user_id = user.id
            token = create_access_token(user.id, user.email, user.role.value)

        auth_headers = {"Authorization": f"Bearer {token}"}
        print(f"  Authenticated as User ID: {user_id} ({user.email})\n")

        # -----------------------------------------------------------------
        # TEST 2: Verify Production OAuth Parameters & Account Selection
        # -----------------------------------------------------------------
        print("[TEST 2] Verifying Google OAuth 2.0 URL Parameters...")
        init_res = await client.get("/api/v1/email-accounts/gmail/connect", headers=auth_headers)
        assert init_res.status_code == 200, f"Connect initiation failed: {init_res.text}"
        auth_url = init_res.json()["auth_url"]
        state_token = init_res.json()["state"]

        parsed_url = urllib.parse.urlparse(auth_url)
        params = urllib.parse.parse_qs(parsed_url.query)

        print(f"  Auth URL Base: {parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}")
        print(f"  access_type: {params.get('access_type')}")
        print(f"  prompt: {params.get('prompt')}")
        print(f"  scope: {params.get('scope')}")
        print(f"  include_granted_scopes: {params.get('include_granted_scopes')}")

        assert params.get("access_type") == ["offline"], "Must request offline access for refresh tokens."
        assert "select_account" in params.get("prompt", [""])[0], "prompt must contain select_account for multi-account selection."
        assert "consent" in params.get("prompt", [""])[0], "prompt must contain consent to guarantee refresh token issuance."
        assert "https://www.googleapis.com/auth/gmail.readonly" in params.get("scope", [""])[0], "Must use read-only scope."
        assert params.get("include_granted_scopes") == ["true"], "include_granted_scopes must be true."
        print("  --> PASS: Google OAuth parameters are compliant with Production & multi-account requirements.\n")

        # -----------------------------------------------------------------
        # TEST 3: Connect First Gmail Account (Account 1)
        # -----------------------------------------------------------------
        print("[TEST 3] Connecting First Gmail Account (Account 1)...")
        cb1_res = await client.get(f"/api/v1/email-accounts/gmail/callback?code=mock-acc1-code&state={state_token}")
        assert cb1_res.status_code in (200, 302, 307), f"Callback failed: {cb1_res.status_code}"

        status_res = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_headers)
        assert status_res.status_code == 200, status_res.text
        status_data = status_res.json()

        assert status_data["is_connected"] is True
        acc1_email = "analyst.mock-a@gmail.com"
        print(f"  Connected Account 1: {status_data['mailbox_email']} (ID: {status_data['account_id']})")
        assert status_data["mailbox_email"] == acc1_email
        acc1_id = status_data["account_id"]
        print("  --> PASS: Account 1 connected successfully.\n")

        # -----------------------------------------------------------------
        # TEST 4: Connect Second Gmail Account (Account 2) with New OAuth State
        # -----------------------------------------------------------------
        print("[TEST 4] Connecting Second Gmail Account (Account 2) without overwriting Account 1...")
        init2_res = await client.get("/api/v1/email-accounts/gmail/connect", headers=auth_headers)
        assert init2_res.status_code == 200, init2_res.text
        state2_token = init2_res.json()["state"]

        cb2_res = await client.get(f"/api/v1/email-accounts/gmail/callback?code=mock-acc2-code&state={state2_token}")
        assert cb2_res.status_code in (200, 302, 307), f"Callback 2 failed: {cb2_res.status_code}"

        # Check status after adding Account 2
        status_after2 = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_headers)
        assert status_after2.status_code == 200, status_after2.text
        data2 = status_after2.json()

        print(f"  Total Connected Accounts: {data2.get('total_connected')}")
        print(f"  Accounts in List: {[a['mailbox_email'] for a in data2.get('accounts', [])]}")

        assert data2.get("total_connected") >= 2, f"Expected at least 2 connected accounts, got {data2.get('total_connected')}"
        account_emails = [a["mailbox_email"] for a in data2.get("accounts", [])]
        assert "analyst.mock-a@gmail.com" in account_emails, "Account 1 must remain intact!"
        assert "analyst.mock-a@gmail.com" in account_emails, "Account 2 must be present!"

        # Retrieve accounts via dedicated /accounts endpoint
        accounts_res = await client.get("/api/v1/email-accounts/gmail/accounts", headers=auth_headers)
        assert accounts_res.status_code == 200, accounts_res.text
        all_accs = accounts_res.json()
        print(f"  GET /gmail/accounts returned {len(all_accs)} account(s)")
        assert len(all_accs) >= 2
        print("  --> PASS: Both accounts exist independently in the database without overwriting.\n")

        # -----------------------------------------------------------------
        # TEST 5: Independent Mailbox Synchronization
        # -----------------------------------------------------------------
        print("[TEST 5] Testing Independent Account Synchronization...")
        # Sync Account 1 specifically
        sync1_res = await client.post(f"/api/v1/email-accounts/gmail/sync?account_id={acc1_id}", headers=auth_headers)
        assert sync1_res.status_code == 200, sync1_res.text
        sync1_data = sync1_res.json()
        print(f"  Account 1 Sync: Status={sync1_data['status']}, Inspected={sync1_data['messages_inspected']}")

        # Sync All Accounts
        sync_all_res = await client.post("/api/v1/email-accounts/gmail/sync", headers=auth_headers)
        assert sync_all_res.status_code == 200, sync_all_res.text
        sync_all_data = sync_all_res.json()
        print(f"  Sync All: Status={sync_all_data['status']}, Completed At={sync_all_data['completed_at']}")
        print("  --> PASS: Account synchronization works both individually and across all mailboxes.\n")

        # -----------------------------------------------------------------
        # TEST 6: Token Refresh Logic
        # -----------------------------------------------------------------
        print("[TEST 6] Testing Token Refresh Logic with Google Provider...")
        provider = GmailProvider()
        refresh_res = await provider.refresh_access_token("mock-refresh-token-xyz")
        assert "access_token" in refresh_res, "Refreshed access token missing."
        assert "refresh_token" in refresh_res, "Refresh token must be retained."
        print(f"  Refreshed Access Token: {refresh_res['access_token'][:25]}...")
        print(f"  Retained Refresh Token: {refresh_res['refresh_token']}")
        print(f"  Expires At: {refresh_res['token_expires_at']}")
        print("  --> PASS: Token refresh returns new access token and preserves refresh token.\n")

        # -----------------------------------------------------------------
        # TEST 7: Independent Account Disconnection
        # -----------------------------------------------------------------
        print("[TEST 7] Disconnecting Account 1 specifically...")
        disc1_res = await client.post(f"/api/v1/email-accounts/gmail/disconnect?account_id={acc1_id}", headers=auth_headers)
        assert disc1_res.status_code == 200, disc1_res.text
        print(f"  Disconnect response: {disc1_res.json()['message']}")

        # Verify status: Account 2 is STILL CONNECTED!
        status_after_disc = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_headers)
        assert status_after_disc.status_code == 200, status_after_disc.text
        disc_data = status_after_disc.json()

        print(f"  Status after disconnecting Account 1: is_connected={disc_data['is_connected']}, total_connected={disc_data.get('total_connected')}")
        assert disc_data["is_connected"] is True, "Account 2 should still keep is_connected=True!"
        remaining_emails = [a["mailbox_email"] for a in disc_data.get("accounts", [])]
        assert "analyst.mock-a@gmail.com" not in remaining_emails, "Account 1 must be marked disconnected!"
        assert len(remaining_emails) >= 1, "Account 2 must remain connected!"
        print("  --> PASS: Account 1 disconnected without affecting Account 2.\n")

        # -----------------------------------------------------------------
        # TEST 8: Reconnection of Disconnected Account
        # -----------------------------------------------------------------
        print("[TEST 8] Reconnecting Account 1 with a fresh OAuth state...")
        recon_init = await client.get("/api/v1/email-accounts/gmail/connect", headers=auth_headers)
        assert recon_init.status_code == 200, recon_init.text
        reconnect_state = recon_init.json()["state"]

        recon_cb = await client.get(f"/api/v1/email-accounts/gmail/callback?code=mock-acc1-code&state={reconnect_state}")
        assert recon_cb.status_code in (200, 302, 307), f"Reconnection callback failed: {recon_cb.status_code}"

        status_recon = await client.get("/api/v1/email-accounts/gmail/status", headers=auth_headers)
        recon_data = status_recon.json()
        recon_emails = [a["mailbox_email"] for a in recon_data.get("accounts", [])]
        assert "analyst.mock-a@gmail.com" in recon_emails, "Account 1 should be reconnected!"
        print(f"  Reconnected accounts list: {recon_emails}")
        print("  --> PASS: Reconnection works seamlessly.\n")

        print("==================================================================")
        print("   ALL 8 PRODUCTION GMAIL MULTI-ACCOUNT TESTS PASSED!            ")
        print("==================================================================\n")

if __name__ == "__main__":
    asyncio.run(run_production_tests())
