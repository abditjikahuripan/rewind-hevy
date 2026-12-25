# REWIND backend deploy

Cloudflare Worker `rewind-hevy-backend`, deployed from this directory
(`backend/cloudflare`) with `npx wrangler deploy` on push to `main`.

Secrets (`HEVY_CLIENT_SECRET`, `REWIND_ENC_KEY`) are set only in the
Cloudflare dashboard, never in this repo.
