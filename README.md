# Aadhaar Pre-Enrolment SaaS — v5

A full-featured Flask SaaS for CSC operators, Aadhaar operators, and admins.

## Features
- **CSC Operator self-registration & login** (`/register`, `/login`)
- **Aadhaar Operator login** with admin-issued credentials only
- **Separate Admin login URL**: `/admin/login`
- **Mock payment gateway** with token number + date/time on success
- **Aadhaar operator submits proof** of UCL completion
- **Admin approval workflow** — set per-task commission split; wallets credited automatically
- **Refund flow** — if admin rejects, money is auto-refunded to CSC operator's wallet
- **In-app notifications** (free, no SMTP needed) with unread badge
- **PWA installable** — "Install App" button shows on desktop & mobile
- **Persistent login** (30-day remember-me) so installed app doesn't re-prompt
- **Friendly authorization errors** — unauthorized actions show a popup, never crash the site
- **Activity logs, analytics, revenue dashboard, branches, expense tracking**

## One-Click Render Deploy
1. Push this folder to GitHub.
2. On Render: **New +** → **Blueprint** → select the repo → **Apply**.
3. Render reads `render.yaml`, provisions a free Postgres DB, and deploys.
4. Set/edit env vars: `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `DEFAULT_FEE`.

## Default Admin
- URL: `/admin/login`
- Username: `admin` (env `ADMIN_USERNAME`)
- Password: `admin123` (env `ADMIN_PASSWORD`) — **change immediately**

## Local Dev
```bash
pip install -r requirements.txt
python app.py
# Visit http://localhost:5000
```

## Routes Overview
| Role | URL |
|------|-----|
| Public | `/`, `/register`, `/login` |
| Admin  | `/admin/login`, `/admin/dashboard`, `/admin/approvals`, `/admin/operators` |
| CSC    | `/csc`, `/csc/new`, `/csc/pay/<id>` |
| Aadhaar| `/aadhaar`, `/aadhaar/process/<id>` |

## Workflow
1. CSC operator self-registers → creates enrolment form → pays (mock) → token issued
2. Aadhaar operator picks task from queue → processes → uploads proof → submits
3. Admin reviews proof → sets commission split → approves (credits wallets) OR refunds
4. All parties notified in-app at every step

## PWA
The site is installable (Add to Home Screen) on Android/iOS/Desktop.
Service worker caches the shell for offline access to already-visited pages.
