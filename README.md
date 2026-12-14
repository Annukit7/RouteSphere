# RouteSphere

A single-service logistics and fleet-management demo. The Express server serves the web app and API from one Render Web Service. Demo data is stored as JSON in `data/`; Render's persistent disk is configured in `render.yaml`.

## Requirements
- Node.js 20+
- npm

## Run locally
```bash
cd RouteSphere
cp .env.example .env
npm install
npm run dev
```
Open http://localhost:4100

## Demo accounts
All demo accounts use password `Demo@123`.
- Admin: `admin@routesphere.demo`
- Dispatcher: `dispatcher@routesphere.demo`
- Driver: `driver@routesphere.demo`
- Warehouse: `warehouse@routesphere.demo`
- Customer: `customer@routesphere.demo`

Signup is enabled. New signups are assigned the Customer role. Admin role assignment is available in the Users section.

## Render deployment
1. Push this folder to a GitHub repository.
2. In Render choose **New + → Blueprint** and select the repository.
3. Render reads `render.yaml`. Deploy the `routesphere` web service.
4. The service uses a persistent disk for demo data. Set a strong `JWT_SECRET` if you configure the service manually.
5. Open the generated `onrender.com` URL.

This is intentionally a single-service deployment to avoid separate frontend/API services. Do not remove the persistent disk if you want JSON demo data to survive restarts. Back up the data directory.

## Included workflows
- Signup, sign-in, sign-out, authenticated sessions and server-side role checks
- Dashboard KPIs, shipment creation and status changes
- Fleet, driver, user and warehouse views
- Driver task view and customer tracking lookup
- Simulated GPS updates and route/ETA estimates
- Local demo assistant (no external AI key required)
- Notifications, analytics, developer profile and API health endpoint

## Notes and limitations
- GPS is simulated; no physical device feed is connected.
- Map visualization is a schematic demo, not a live map provider.
- The assistant uses deterministic demo logic; connect a hosted model separately for real LLM responses.
- JSON storage is suitable for a self-contained demonstration, not a high-concurrency production logistics system. For production, migrate to PostgreSQL, add object storage for proof-of-delivery files, observability, backups and security review.
- Set a unique strong `JWT_SECRET` in production. Demo credentials are public and must be changed before real use.
