# Phase 24 — Production Deployment Architecture & Runbook (Aakash Sir)

## 1. Verified Hosting & Service Evaluation (Free-Tier Limits & Restrictions)

| Layer | Recommended Service | Verified Free Tier / Cost Reality | Key Restrictions to Know |
|---|---|---|---|
| **Backend API & Signaling** | **Render Web Service** | **$0/mo** (512 MB RAM, shared CPU, 750 instance-hrs/mo) | Sleeps after **15 min idle** (30–60s cold start). **No persistent local disk** on free tier—must use external PostgreSQL + Cloudflare R2. Paid Starter ($7/mo) eliminates spin-down. |
| **PostgreSQL Database** | **Neon Serverless PostgreSQL** *(chosen over Render Free Postgres)* | **$0/mo permanent** (1 GB/project, 100 CU-hours/mo, 5 GB egress, auto-scales up to 2 CU / 8 GB RAM) | Render's Free PostgreSQL **expires 30 days after creation** and lacks automated backups. Neon's free tier does not expire; scales to zero after 5 min idle. |
| **PDFs, 2D Videos & Recordings** | **Cloudflare R2** | **$0/mo permanent** (10 GB-month Standard storage, 1M Class A write ops/mo, 10M Class B read ops/mo, **$0 egress fees**) | Requires adding a payment method on Cloudflare dashboard for R2 activation even within the free allowance. Zero bandwidth egress charges make it ideal for CBSE PDFs and 2D lessons. |
| **Live Classroom WebRTC** | **LiveKit Cloud (`Build` plan)** + WebSocket Whiteboard | **$0/mo** (no credit card: 5,000 participant min/mo, 50 GB egress/mo, up to 100 concurrent participants) | Hard cap once monthly quota is reached; upgrade to `Ship` ($50/mo) for production scale above 5,000 participant-minutes. |
| **Web Dashboards** | **Cloudflare Pages** (or Render static) | **$0/mo** (unlimited static bandwidth, 500 builds/month) | Serve `backend/public/` as static frontend or directly from the Render Node service. |
| **Email Verification & Recovery** | **Resend** | Free tier available (domain verification required for external recipients) | Unverified domains can only email the account owner; verify your sending domain before opening public signups. |
| **Phone OTP SMS** | **Twilio SMS** | **Paid per-SMS** (free trial accounts only send to verified numbers and prepend trial notices) | **Not free for production SMS**; fund a Twilio/MSG91 account and set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER` before enabling Phone OTP. |
| **AI Inference & Fallback** | **Firebase AI Logic (`gemini-3.8-flash`)** + Universal OpenAI-compatible Chain | Keyless App Check default in Android + Owner/User Groq/OpenRouter/Together fallback | Server-side fallback keys stay in Render Secret Env / Android Keystore (AES-256-GCM)—never in APK assets. |
| **Logging & Error Monitoring** | **Render Logs + Sentry** | Structured JSON logs on stdout + Sentry DSN error capture | Configure `SENTRY_DSN` in Render Environment Variables for real-time exception alerts. |

---

## 2. Environment Configurations (Local vs Testing vs Production)

- **Local Development**: `backend/.env.development.example` -> copy to `backend/.env` for local PostgreSQL + Node testing (`npm run migrate && npm start`).
- **Automated Testing**: `backend/.env.test.example` -> used by `node --test backend/tests/api.test.js` and `FIRESTORE_EMULATOR_HOST="127.0.0.1:8085" node --test firestore.test.js`.
- **Production**: `backend/.env.production.example` -> configure all secrets directly inside **Render Dashboard → Environment**.
- **Android Production APK**:
  - Never uses `http://localhost` or `10.0.2.2`, and `android:usesCleartextTraffic="false"` is enforced in `AndroidManifest.xml`.
  - Set the deployed HTTPS backend URL at build time without touching code:
    ```bash
    gradle :app:assembleRelease -PAAKASH_SIR_API_URL="https://aakash-sir-api.onrender.com"
    ```

---

## 3. Step-by-Step Deployment Setup

1. **Provision Neon PostgreSQL**:
   - Create a Neon project (e.g., `ap-southeast-1` Singapore or closest to students).
   - Copy the pooled/SSL `DATABASE_URL` (`postgresql://...?sslmode=require`).
2. **Provision Cloudflare R2 & Pages**:
   - Create R2 bucket `aakash-sir-media`, generate an API Token with Object Read & Write permissions, and attach a custom public domain (`R2_PUBLIC_BASE_URL`) if serving public PDFs.
   - Optionally deploy `backend/public/` to Cloudflare Pages.
3. **Provision LiveKit Cloud, Resend, Twilio & Sentry**:
   - Create a LiveKit Cloud `Build` project (`LIVEKIT_URL`, `LIVEKIT_API_KEY`, `LIVEKIT_API_SECRET`).
   - Verify domain in Resend (`RESEND_API_KEY`, `EMAIL_FROM`).
   - Add Twilio SMS credentials (`TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER`) and Sentry (`SENTRY_DSN`).
4. **Deploy Backend on Render**:
   - Connect your GitHub repository to Render using **`backend/render.yaml`** (Blueprint).
   - Render runs `npm install` on build and `npm run migrate && npm start` on start (automatically executing `001_initial_schema.sql` and `002_prod_auth_storage.sql`).
   - Fill in all `sync: false` secrets (`DATABASE_URL`, `ADMIN_BOOTSTRAP_SECRET`, `APP_PUBLIC_BASE_URL`, `CORS_ORIGIN`, etc.).
5. **First-Time Platform Owner & Admin Password Claim**:
   - **Android App**: Sign in with Google → open **Control** → enter your chosen **Admin Master Password (6+ chars)** → tap **Claim Platform Owner**.
   - **Render Backend**: Call `POST /api/auth/claim-owner` (or use the Web Portal at your Render URL) with `ADMIN_BOOTSTRAP_SECRET` + your chosen **Admin Password (8+ chars)**.
   - Use that Admin Password whenever creating Teacher profiles.
6. **GitHub Actions CI/CD**:
   - `.github/workflows/ci-deploy.yml` runs backend unit tests, Android Robolectric tests, builds the APK, and triggers `RENDER_DEPLOY_HOOK_URL` on `main`.

---

## 4. Backups, Recovery & Rollback

### Database Backups (Neon PostgreSQL)
- **Automated Point-in-Time / Branch Snapshots**: Create a Neon branch before every schema migration (`neon branches create --name pre-migration-YYYYMMDD`).
- **Logical Dump Backup**:
  ```bash
  pg_dump "$DATABASE_URL" --format=custom --no-owner --file="backup_$(date +%Y%m%d_%H%M%S).dump"
  ```
- **Restore**:
  ```bash
  pg_restore --clean --if-exists --no-owner --dbname="$DATABASE_URL" backup_YYYYMMDD_HHMMSS.dump
  ```

### Cloudflare R2 Backups
- Enable **R2 Object Versioning** or configure periodic `rclone sync r2:aakash-sir-media s3:aakash-sir-archive` for PDFs and recorded lectures.

### Rollback Procedure
1. **Backend Code**: In Render Dashboard → **Events / Deploys**, click **Rollback to this deploy** on the previous healthy commit.
2. **Database Schema**: Restore the pre-migration Neon branch or `pg_dump` snapshot taken prior to the migration.
3. **Android APK**: Keep the previous signed APK/AAB version (`versionCode` incremented strictly forward in `app/build.gradle.kts` for Play Store rollouts).

---

## 5. Post-Deployment Verification

Run the automated verification suite against your live Render URL after provisioning credentials:
```bash
BASE_URL="https://your-service.onrender.com" node backend/scripts/verify-deployment.mjs
```
Manual checklist:
- [ ] `GET /api/health` returns `postgres: "connected"` and `objectStorage: "cloudflare-r2"`
- [ ] Student registration, Google Sign-In, email verification, password reset & 2FA verified
- [ ] R2 presigned PDF/2D video upload & download verified
- [ ] LiveKit token minting + WebSocket whiteboard sync verified across 2 devices/networks
- [ ] AI fallback chain verified (primary failure falls back cleanly)
- [ ] Push notifications verified on physical Android device
- [ ] Admin password verification + Teacher profile permissions verified
