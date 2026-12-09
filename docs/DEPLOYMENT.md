# Deployment Guide

## Prerequisites

- Python 3.11+
- Node.js 18+ (for Next.js frontend)
- PostgreSQL (or SQLite for development)

## Backend Deployment

1. Install dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```

2. Configure environment variables:
   - `VULNEX_SECRET` - Must be at least 32 characters in production
   - `VULNEX_ENV` - Set to `production` for production mode
   - `DATABASE_URL` - Path to SQLite file or PostgreSQL connection string

3. Initialize the database:
   ```bash
   cd backend
   python -c "from vulnex_core import db; db.init()"
   ```

4. Run the backend:
   ```bash
   uvicorn vulnex_core.router:app --host 0.0.0.0 --port 8000
   ```

## Frontend Deployment

1. Install dependencies:
   ```bash
   cd frontend
   npm install
   ```

2. Build the frontend:
   ```bash
   npm run build
   ```

3. Start the production server:
   ```bash
   npm start
   ```

## Security Headers

Security headers are **implemented** in `frontend/next.config.js`:

- **Content-Security-Policy**: Restricts scripts, styles, images, fonts, connections, frames, and objects
- **X-Content-Type-Options**: `nosniff`
- **Referrer-Policy**: `strict-origin-when-cross-origin`
- **X-Frame-Options**: `DENY`
- **Permissions-Policy**: Disables accelerometer, camera, geolocation, gyroscope, magnetometer, microphone, payment, USB

These headers are automatically applied to all routes via Next.js `headers()` config.

## Kill Switch

The application includes a global kill switch (`KILL = threading.Event()` in `control.py`). When engaged, all egress through `ScopedExecutor` is refused. This is controlled via the `/api/v2/killswitch` endpoint (admin only).

## Production Checklist

- [ ] VULNEX_SECRET is >= 32 characters
- [ ] VULNEX_ENV=production is set
- [ ] Database is properly initialized
- [ ] SSL/TLS is configured for HTTPS
- [ ] CSP headers are configured (already in next.config.js)
- [ ] Regular backups of the SQLite database

## Environment Variables Reference

| Variable | Required | Description |
|---|---|---|
| VULNEX_SECRET | Yes (prod) | JWT signing secret, >= 32 chars in production |
| VULNEX_ENV | No | `production` or `development` (default: development) |
| DATABASE_URL | No | SQLite path or PostgreSQL URL (default: `./vulnex.db`) |
| CRAWL_MAX_PAGES | No | Max pages for web crawl (default: 20) |
| MAX_RPS | No | Max requests per second for egress (default: 10) |
| TOKEN_TTL_MINUTES | No | JWT token TTL in minutes (default: 30) |