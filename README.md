# API Hub

Starlette + MongoDB Atlas admin dashboard for Vercel.

## Included
- Admin login with signed session cookie
- Add, list, enable/disable, and delete API records
- Create API keys (only SHA-256 hashes are stored; raw key is shown once)
- Revoke API keys
- Dashboard counters and database health check

This starter manages API records and API keys. It does not include an upstream proxy/forwarding endpoint.

## Deploy
1. Upload the contents of this folder to a GitHub repository.
2. Import that repository into Vercel.
3. Add Environment Variables in Vercel Project Settings: `MONGODB_URI`, `MONGODB_DB` (`api_hub`), `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `SESSION_SECRET`, and `COOKIE_SECURE` (`true`).
4. Configure MongoDB Atlas network access according to Atlas guidance.
5. Deploy and open `https://YOUR-PROJECT.vercel.app/admin`.

Never commit `.env` or real credentials. Rotate any database password previously pasted into a chat or committed to a repository. Use only data sources you are authorized to manage; do not publish private personal information.
