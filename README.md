# EarnPro India — Professional Website Starter

Mobile-first Node.js + Express + SQLite rewards/tasks portal. Includes:
- User signup/login, bcrypt password hashing, email OTP verification
- User dashboard, wallet balance and transaction history
- Task listings and task submissions with admin approval
- Manual UPI deposit request with reference/UTR and admin review
- Withdrawal request, balance reservation, approve/reject workflow
- Admin dashboard with users, deposits, withdrawals, task claims and task management
- Admin-issued one-off bonus and wallet refund records
- Optional 7% promotional cashback on admin-approved deposits, with configurable maximum
- Responsive public landing page and clear promotional disclosure

## Run
1. Install Node.js 20+ on a computer or supported Android terminal environment.
2. Copy `.env.example` to `.env`.
3. Set a strong, unique `ADMIN_PASSWORD` and long random `SESSION_SECRET`.
4. Install dependencies and run:
   ```bash
   npm install
   npm start
   ```
5. Visit `http://localhost:3000`. Local development OTP appears in terminal unless SMTP is configured.

## 7% campaign configuration
Cashback is **OFF by default**. To activate only after you have a funded promotion and published terms, set:
```env
PROMO_CASHBACK_ENABLED=true
PROMO_CASHBACK_RATE=0.07
PROMO_CASHBACK_MAX=1000
```
When an admin approves a verified deposit, the system credits the deposit amount and eligible promotional cashback, and writes the cashback as a separate wallet ledger transaction. Example: ₹100 deposit -> ₹100 deposit credit + ₹7 promo cashback = ₹107 wallet credit, subject to campaign eligibility and cap. It is a marketing reward, not investment yield, interest, or guaranteed profit. Do not fund rewards or payouts using later users' deposits.

## Important limitations before public launch
This is a starter project, not an audited production financial platform:
- UTR is user-entered and does not independently prove payment. Verify deposits through your bank/payment provider dashboard or integrate a merchant payment gateway.
- Admin approving a withdrawal only changes app status; this app does not send a real UPI/bank payout.
- OTP in local mode is printed to the server console. Configure SMTP/provider before public launch.
- For production use HTTPS, secure session storage, CSRF protection, admin MFA, audit logs, backups, monitoring, database migrations and security review.
- Publish accurate Terms, Privacy Policy, cashback campaign eligibility/cap/expiry, refund policy, support contact and grievance process.
- Obtain professional legal, tax, accounting and payment-provider advice for your business model and Indian compliance. Do not advertise guaranteed returns or mislead users about payout/payment status.
- Never publish `.env` or expose admin credentials.

## Admin access
Initial admin account is created from `.env` values at first startup. Change the default credentials before any deployment.

## Render deployment shortcut
A `render.yaml` Blueprint is included. Upload this project to a GitHub repository, then in Render choose **New + → Blueprint**, connect the repo and follow the prompts. Set ADMIN_EMAIL, ADMIN_PASSWORD and SMTP variables in the Render dashboard. The blueprint uses a persistent disk for SQLite; this requires a paid Render web service/disk plan and is not available on every free hosting tier. Cashback remains disabled by default.
