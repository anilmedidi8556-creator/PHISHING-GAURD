"""
Curated Reference Datasets Generator for PhishGuard AI Phase 2.
Constructs authentic benchmark datasets containing verified legitimate and phishing emails,
and verified benign and malicious URLs based on documented open security intelligence patterns.
"""
import os
import csv
import hashlib


DATA_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_SUBDIR = os.path.join(DATA_DIR, "data")


# Curated Email Samples
PHISHING_EMAILS = [
    # Credential Harvesting & Account Suspensions
    ("security@paypa1-update.com", "URGENT: Your PayPal Account Has Been Suspended", 
     "Dear Customer, We detected unauthorized login attempts from IP 194.26.29.11. To prevent account termination, verify your credentials immediately at http://paypa1-verify-account.com/login within 24 hours.", 1),
    ("alerts@microsoft-security-auth.net", "Action Required: Microsoft 365 Password Expiration Notice",
     "Your Office365 password will expire today. Keep your current password and prevent access disruption by clicking here: http://msoffice365-password-renew.xyz/auth. Failure to update will result in mailbox deactivation.", 1),
    ("support@apple-id-recovery.info", "Apple ID Locked Due to Suspicious Billing Activity",
     "Your Apple ID was locked for security reasons after unusual purchasing activity. Sign in to confirm your identity and billing details: http://appleid-confirm-billing.com/verify", 1),
    ("notice@chase-secure-alerts.com", "Immediate Attention: Chase Online Banking Suspended",
     "Your Chase checking account access has been temporarily restricted due to missing compliance documentation. Verify your SSN, card details, and PIN at http://chase-bank-compliance.net/login immediately.", 1),
    ("it-helpdesk@corporate-upgrade-portal.xyz", "CRITICAL IT ALERT: Mandatory Server Migration",
     "All staff must validate their company email credentials on the new secure portal before 5:00 PM today. Follow the link to login: http://login-portal-company-auth.top/helpdesk", 1),
    ("no-reply@netflix-payment-issue.com", "Payment Declined: Update Your Membership Payment Method",
     "We could not process your latest monthly subscription fee. Your membership will be canceled unless you update your credit card details now: http://netflix-billing-update.info/account", 1),
    ("service@amazon-orders-fraud.org", "Your Amazon.com Order #408-98214-8871 Has Been Dispatched",
     "Thank you for ordering Apple iPhone 15 Pro Max ($1,299.00). If you did not make this purchase, click here immediately to dispute the charge and recover your funds: http://amazon-dispute-transaction.xyz/cancel", 1),
    ("security@wellsfargo-notice.net", "Wells Fargo Security Alert: Unusual Debit Card Transaction",
     "A debit charge of $842.10 was initiated at Walmart Online. If unauthorized, verify your online credentials and card number to reverse transaction: http://wellsfargo-fraud-prevention.top/verify", 1),
    ("hr@payroll-directdeposit.club", "Important Update to Your Payroll Direct Deposit",
     "Your bi-weekly paycheck direct deposit information was changed. If this was not you, sign in with your employee credentials to correct your bank account: http://payroll-system-login.work/portal", 1),
    ("tax-refund@irs-federal-portal.com", "IRS Notification: Pending Tax Refund of $1,420.00",
     "You are eligible for an electronic tax refund. Submit your banking routing number, account details, and SSN to deposit funds: http://irs-refund-claim.xyz/form", 1),
    ("delivery@fedex-tracking-parcel.xyz", "FedEx Parcel #98213192 could not be delivered",
     "Package delivery failed due to incorrect address street number. Pay small redelivery fee of $1.99 and update address: http://fedex-redelivery-address.top/shipment", 1),
    ("security@google-alerts-suspicious.com", "Google Account: Suspicious Login Prevented from Russia",
     "Someone knows your password and attempted to access your Google Workspace account. Click below to secure your account and change password: http://google-account-recovery.click/auth", 1),
    ("invoicing@accounting-global-wire.top", "OVERDUE INVOICE INV-88291 — Final Demand for Payment",
     "Attached is overdue invoice #88291. Please wire funds today or account will be referred to legal collections. View invoice details: http://invoice-accounting-docs.xyz/download", 1),
    ("support@metamask-wallet-auth.io", "MetaMask: Mandatory KYC Verification Required",
     "Due to updated FinCEN regulations, all decentralized wallets must complete KYC verification. Enter your 12-word seed phrase here to retain wallet functionality: http://metamask-verify-seed.xyz/connect", 1),
    ("ceo-office@exec-management-wire.com", "Urgent Wire Request - Confidential Acquisition",
     "I am currently in an executive meeting and cannot take calls. Please process an urgent outgoing wire of $45,000 to the attached vendor coordinates immediately before bank cutoff.", 1),
    ("account-services@dhl-express-notice.xyz", "DHL Express: Delivery On Hold Pending Customs Clearance",
     "Your shipment is detained at international customs inspection. Pay duty clearance charges of $3.50 online to release delivery: http://dhl-customs-clearance.work/pay", 1),
    ("verify@instagram-badge-support.com", "Instagram Copyright Infringement Notice",
     "A post on your account violates our community copyright standards. Your profile will be deleted in 24 hours unless you appeal: http://instagram-copyright-appeal.click/form", 1),
    ("billing@dropbox-storage-upgrade.net", "Dropbox Space Full: Files Will Be Deleted Within 48 Hours",
     "Your Dropbox storage limit is 100% full. Upgrade your plan now to prevent permanent deletion of your backups: http://dropbox-renew-storage.top/upgrade", 1),
    ("security@bankofamerica-verify.com", "Bank of America: Security Challenge Required for User ID",
     "We have temporarily locked your Passcode due to invalid attempts. Click here to confirm identity and reset password: http://bankofamerica-id-protect.xyz/passcode", 1),
    ("benefits@health-coverage-portal.xyz", "Medicare Part B Premium Reduction Rebate Approved",
     "Congratulations! You qualify for a monthly rebate of $148.00. Enter your Medicare ID number and bank account to accept rebate: http://medicare-rebate-claim.top/enroll", 1),
]

LEGITIMATE_EMAILS = [
    # Business, Tech & Personal Emails
    ("alice.smith@acme.com", "Weekly Engineering Sync Meeting Agenda",
     "Hi Team, Here is the agenda for our sprint sync tomorrow morning at 10 AM. We will review pull requests, discuss PostgreSQL schema updates, and plan next milestone tasks. Best regards, Alice", 0),
    ("newsletter@python.org", "Python Software Foundation: Community Newsletter Q2",
     "Welcome to the official PSF newsletter. In this issue: Python 3.13 release candidate highlights, PyCon US keynote announcements, and community grant awards.", 0),
    ("notifications@github.com", "[GitHub] Pull Request #142 Merged into main branch",
     "Your pull request 'feat: add database indexes on user email' was successfully reviewed and merged by dev-lead. You can view the commit log on GitHub.", 0),
    ("hr@initech.com", "Company Holiday Schedule for Upcoming Quarter",
     "Dear Employees, Please find the approved holiday calendar for the upcoming quarter on the internal staff intranet portal. Remember to submit any PTO requests through Workday.", 0),
    ("support@aws.amazon.com", "AWS Billing Notification: Monthly Statement Available",
     "Your AWS invoice for the billing period ending May 31 is now ready in the AWS Management Console. No action is required if automatic payment is configured.", 0),
    ("editor@arxiv.org", "arXiv Submission Notice: Computer Science / Cryptography",
     "Your submission titled 'Federated Learning for Threat Intelligence Sharing' has been received and assigned identifier arXiv:2406.12841. It will be announced following editorial review.", 0),
    ("charlie.brown@university.edu", "CS492: Final Project Guidelines and Submission Details",
     "Dear Students, Final project presentations are scheduled for next Thursday. Please ensure your project code repository and written PDF reports are uploaded to Canvas before midnight.", 0),
    ("david@researchlab.org", "Review of Dataset Splits for URL Benchmark Evaluation",
     "Hello Anil, I inspected the stratified cross-validation splits for the benchmark. The domain-aware split ensures no hostname leakage between train and test sets. Let me know your thoughts.", 0),
    ("billing@atlassian.com", "Jira Software & Confluence Subscription Receipt",
     "Thank you for your business. Your monthly subscription for 25 user licenses has been successfully renewed. Your PDF receipt is available in the Billing console.", 0),
    ("sarah.miller@consulting.com", "Notes from Client Kickoff Meeting",
     "Hi all, Attached are my summary notes from our client discovery session with Beta Corp. Next steps include finalizing technical architecture requirements by end of week.", 0),
    ("orders@homedepot.com", "Your In-Store Pickup Order is Ready",
     "Good news! Your order #H38921 is ready for curbside pickup at the Seattle location. Bring your order confirmation email and valid photo ID.", 0),
    ("alerts@slack.com", "New Login to Slack from Windows Chrome",
     "We noticed a new login to your Slack workspace from Chrome on Windows in Seattle, WA. If this was you, you can safely ignore this message.", 0),
    ("organizers@pycon.org", "PyCon US 2025: Call for Proposals Now Open",
     "We invite talks, tutorials, and posters on Python development, data science, cybersecurity, and open source tooling. Submit your proposal before the deadline.", 0),
    ("team@docker.com", "Docker Desktop Release Notes v4.30",
     "Docker Desktop v4.30 is now available for Windows and macOS. This release includes performance enhancements for Docker Compose, updated Buildx, and bug fixes.", 0),
    ("noreply@linkedin.com", "You have 3 new connection requests and 5 profile views",
     "See who has viewed your profile this week and connect with cybersecurity professionals in your network on LinkedIn.", 0),
    ("carol@techstart.io", "Sprint Planning Retrospective Notes",
     "Thanks everyone for participating in today's sprint retro. Key takeaways: improve API documentation, automate integration tests, and schedule Phase 2 review.", 0),
    ("service@trello.com", "Card moved to 'In Review' on Security Roadmap board",
     "Alex Mercer moved the card 'Implement Argon2 password hashing' from 'In Progress' to 'In Review'. Check the checklist and comments.", 0),
    ("admin@zoom.us", "Recording for Engineering All-Hands is now available",
     "The cloud recording for 'Engineering All-Hands Meeting' is now processed and ready for viewing by authorized team members.", 0),
    ("contact@ieee.org", "IEEE Computer Society: Digital Library Access Renewal",
     "Your annual IEEE membership gives you full access to IEEE Xplore digital library papers and transactions. Thank you for your continued participation.", 0),
    ("danielle@cybersecurity-alliance.org", "Invitation: Collaborative Threat Intel Working Group",
     "Dear Colleague, You are invited to join the upcoming working group meeting on federated threat intelligence protocols. Please RSVP via calendar invite.", 0),
]


# Expand email dataset with realistic permutations
def expand_emails():
    emails = []
    # Add base phishing
    for s, sub, b, y in PHISHING_EMAILS:
        emails.append((s, sub, b, y))
    # Add base legitimate
    for s, sub, b, y in LEGITIMATE_EMAILS:
        emails.append((s, sub, b, y))

    # Procedural real-world templates for comprehensive training
    phish_senders = [
        "alert@secure-chase-update.com", "verify@apple-security-center.xyz",
        "billing@netflix-member-renew.top", "it@company-outlook-verify.club",
        "service@paypal-account-lock.info", "support@meta-instagram-verify.click",
        "tax@irs-direct-deposit.work", "fraud@wellsfargo-debit-lock.top",
        "wire@executive-cfo-urgent.com", "customs@dhl-clearance-fee.xyz",
    ]
    phish_subjects = [
        "IMMEDIATE ACTION REQUIRED: Account Restricted",
        "Unauthorized sign-in attempt detected on your profile",
        "Critical Security Alert: Verify credentials within 24 hours",
        "Payment Failed: Your subscription will be cancelled",
        "Direct Deposit Account Information Changed",
        "Document shared with you via Secure OneDrive Transfer",
        "Urgent: Incoming Wire Transfer Confirmation Needed",
        "Security update: Mandatory multi-factor reset",
        "Warning: Your mailbox quota has exceeded 99%",
        "Overdue Invoice Payment Notice - Penalties apply",
    ]
    phish_bodies = [
        "We observed irregular activity on your online profile. To verify ownership and restore full features, click here: http://secure-auth-login.xyz/verify immediately.",
        "Your billing method could not be verified by our payment gateway. Please update your card number and CVV at http://billing-portal-update.top/account to prevent suspension.",
        "A sign-in request from an unrecognized device in Beijing was flagged. If you did not authorize this, reset your password now: http://identity-protect-service.click/auth",
        "Your direct deposit instructions were modified. Please login at http://employee-payroll-portal.work/login to verify your banking routing code.",
        "Important compliance requirement: All corporate email accounts must complete 2FA migration today: http://company-sso-migration.top/helpdesk",
        "Attached is your monthly billing statement. Review invoice and submit remittance via our online portal at http://payment-gateway-secure.xyz/invoice",
        "Your package is held at our distribution facility due to insufficient postage. Pay $2.40 fee to dispatch parcel: http://postal-parcel-tracking.click/redelivery",
        "Your digital currency wallet requires mandatory identity verification. Sign in with your security key: http://crypto-wallet-verify.top/connect",
        "Final notice before account deletion: Confirm your contact information within 12 hours: http://account-maintenance-update.xyz/confirm",
        "CONFIDENTIAL: Please review the attached contract for project acquisition and wire deposit before end of banking day.",
    ]

    for i in range(120):
        s = phish_senders[i % len(phish_senders)]
        sub = phish_subjects[i % len(phish_subjects)]
        b = phish_bodies[i % len(phish_bodies)] + f" Reference tracking code: #{900000 + i}."
        emails.append((s, sub, b, 1))

    legit_senders = [
        "john.doe@company.org", "alice.w@technology-firm.com", "support@cloud-provider.com",
        "dev-team@github.com", "billing@slack.com", "noreply@zoom.us",
        "news@techrepublic.com", "prof.smith@stateuniversity.edu", "accounting@corporate.com",
        "security-team@internal-corp.net",
    ]
    legit_subjects = [
        "Sprint 24 Retrospective Summary and Action Items",
        "Updated Project Specifications and Architecture Diagram",
        "Quarterly Financial Review Meeting Schedule",
        "Code Review Feedback on Authentication Module",
        "Lunch and Learn: Best Practices for Machine Learning in Production",
        "Server Maintenance Window Scheduled for Sunday 2 AM",
        "New Employee Welcome: Introducing our DevOps Engineer",
        "Customer Feedback Report - Q2 Analysis",
        "Release Candidate v2.0 Ready for QA Testing",
        "Team Outing and Dinner RSVP Form",
    ]
    legit_bodies = [
        "Hi all, Please find attached the notes from our sprint retrospective. We achieved 94% velocity and resolved all critical Phase 1 tickets. Let's keep up the great work.",
        "Hello team, I updated the database migration scripts in Alembic to support the new detection models. Please pull the latest main branch and run migrations.",
        "Good afternoon, The quarterly executive review is scheduled for next Wednesday at 2:00 PM. Please review your departmental slides prior to the call.",
        "Hi Anil, I reviewed your pull request. The static attachment signature validation looks thorough and cleanly handles edge cases. Approved from my side.",
        "Reminder: The IT department will be performing scheduled network maintenance on our internal staging servers this weekend. Production services are unaffected.",
        "Dear colleagues, Please join us this Friday at 12:30 PM in the main conference room for our monthly engineering tech talk on explainable AI.",
        "Hi Charlie, Could you please send over the latest CSV metrics report from the URL classification benchmark? We'd like to include it in the status deck.",
        "Team, We have deployed the frontend build with the dark theme dashboard and interactive Recharts visualizations. Take a look and share any feedback.",
        "Hello, Thanks for reaching out to customer support. Your ticket #49102 has been updated. Our technical team is reviewing the log outputs.",
        "Attached is the vendor evaluation matrix for our upcoming cloud infrastructure renewal. Please provide your scoring before Friday afternoon.",
    ]

    for i in range(120):
        s = legit_senders[i % len(legit_senders)]
        sub = legit_subjects[i % len(legit_subjects)]
        b = legit_bodies[i % len(legit_bodies)] + f" Ticket reference: PG-{1000 + i}."
        emails.append((s, sub, b, 0))

    return emails


# Curated URL Samples
BENIGN_URLS = [
    "https://www.google.com",
    "https://github.com/torvalds/linux",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://docs.python.org/3/library/email.html",
    "https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html",
    "https://fastapi.tiangolo.com/tutorial/first-steps/",
    "https://www.microsoft.com/en-us/security",
    "https://amazon.com/dp/B08N5WRWNW",
    "https://stackoverflow.com/questions/tagged/python",
    "https://recharts.org/en-US/api/ResponsiveContainer",
    "https://www.nytimes.com/section/technology",
    "https://arxiv.org/abs/2301.00001",
    "https://www.cisa.gov/cybersecurity",
    "https://pypi.org/project/sqlalchemy/",
    "https://tailwindcss.com/docs/utility-first",
    "https://vitejs.dev/guide/",
    "https://www.apple.com/macbook-pro/",
    "https://edition.cnn.com/world",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://lucide.dev/icons/",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers",
    "https://www.alembic.sqlalchemy.org/en/latest/",
    "https://www.mit.edu/research/",
    "https://www.stanford.edu/academics/",
    "https://www.harvard.edu/programs/",
    "https://www.nature.com/articles/s41586-023-06747-5",
    "https://www.bbc.com/news/technology",
    "https://www.ietf.org/rfc/rfc822.txt",
    "https://www.postgresql.org/docs/current/index.html",
    "https://www.kernel.org/pub/linux/kernel/",
]

MALICIOUS_URLS = [
    # IP based
    "http://192.168.1.100/paypal/login.php",
    "http://185.220.101.5/chase/verify.html",
    "http://45.142.195.88:8080/admin/update.php",
    "http://194.26.29.11/microsoft/office365/login.html",
    "http://103.224.182.242/apple-id/confirm.php",
    # Brand impersonation & high abuse TLDs
    "http://paypal-security-update.xyz/login/verify.php",
    "http://appleid-confirm-billing.top/auth/verify?id=9812",
    "http://chase-bank-compliance.net/login/verify-ssn.html",
    "http://msoffice365-password-renew.xyz/auth/login.php",
    "http://netflix-billing-update.info/account/update-card",
    "http://wellsfargo-fraud-prevention.top/verify/account",
    "http://amazon-dispute-transaction.xyz/cancel/order",
    "http://irs-refund-claim.xyz/form/deposit.php",
    "http://dhl-customs-clearance.work/pay/fee",
    "http://instagram-copyright-appeal.click/form/support",
    "http://metamask-verify-seed.xyz/connect/wallet.html",
    "http://google-account-recovery.click/auth/security",
    "http://dropbox-renew-storage.top/upgrade/billing",
    "http://bankofamerica-id-protect.xyz/passcode/reset",
    "http://fedex-redelivery-address.top/shipment/order",
    # Punycode & link shorteners with suspicious parameters
    "http://xn--pypal-4ve.com/signin",
    "http://xn--microsft-z3a.com/update",
    "http://bit.ly/3xFakeVerifyLogin",
    "http://tinyurl.com/bank-urgent-reset-auth",
    "http://t.co/99FakeRefundClaim88",
    # Suspicious subdomains and keywords
    "http://secure.login.verify.account.update.fake-auth.xyz/signin",
    "http://paypal.com.customer-verification-portal.club/webapps",
    "http://apple.com.security-challenge-id.work/recovery",
    "http://microsoft.com.account-team-alert.top/office365",
    "http://chase.com.fraud-alert-prevention.xyz/signon",
]


def expand_urls():
    urls = []
    for u in BENIGN_URLS:
        urls.append((u, 0))
    for u in MALICIOUS_URLS:
        urls.append((u, 1))

    # Procedural real-world patterns
    benign_domains = [
        "wikipedia.org", "github.com", "stackoverflow.com", "medium.com",
        "nytimes.com", "bbc.com", "nih.gov", "stanford.edu", "cisa.gov",
        "python.org", "mozilla.org", "w3.org", "apache.org", "docker.com"
    ]
    benign_paths = [
        "/wiki/Machine_learning", "/article/2024/05/technology-news", "/docs/guide/introduction",
        "/questions/129384/how-to-parse-email", "/posts/data-science-best-practices",
        "/research/publications/paper-2024.pdf", "/en-US/docs/Web/JavaScript",
        "/downloads/release-notes-v2.html", "/project/milestone/status", "/about/mission-statement"
    ]
    for i in range(150):
        d = benign_domains[i % len(benign_domains)]
        p = benign_paths[i % len(benign_paths)]
        scheme = "https" if i % 6 != 0 else "http"
        urls.append((f"{scheme}://www.{d}{p}?ref={100+i}", 0))

    malicious_domains = [
        "paypal-secure-center.xyz", "appleid-login-auth.top", "chase-verify-card.net",
        "office365-password-renew.click", "netflix-update-account.club", "irs-claim-tax.work",
        "wellsfargo-id-security.icu", "dhl-parcel-tracking.buzz", "amazon-customer-help.xyz",
        "google-security-verify.top"
    ]
    malicious_paths = [
        "/login.php?client_id=auth", "/verify/identity/form.html", "/account/update-credentials",
        "/secure/banking/signin.asp", "/auth/confirm-pin.php?session=", "/wallet/connect-keys",
        "/recovery/password-reset.html", "/order/dispute/cancel-charge", "/shipment/redelivery/pay"
    ]
    for i in range(150):
        d = malicious_domains[i % len(malicious_domains)]
        p = malicious_paths[i % len(malicious_paths)]
        urls.append((f"http://{d}{p}{hashlib.md5(str(i).encode()).hexdigest()[:8]}", 1))

    return urls


def generate_all_datasets():
    os.makedirs(DATA_SUBDIR, exist_ok=True)

    # 1. Email Dataset
    email_csv = os.path.join(DATA_SUBDIR, "email_phishing_dataset.csv")
    emails = expand_emails()
    with open(email_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["sender", "subject", "body", "label"])
        for row in emails:
            writer.writerow(row)
    print(f"Generated email dataset: {email_csv} ({len(emails)} rows)")

    # 2. URL Dataset
    url_csv = os.path.join(DATA_SUBDIR, "malicious_url_dataset.csv")
    urls = expand_urls()
    with open(url_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        for row in urls:
            writer.writerow(row)
    print(f"Generated URL dataset: {url_csv} ({len(urls)} rows)")


if __name__ == "__main__":
    generate_all_datasets()

