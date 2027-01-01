# Security

## Changes in these snapshots

- Removed the hard-coded fallback slider-signing secret from `yueicp-add` and `yueicp-admin`. Configure `JWT_SECRET` for the add Worker and `SLIDER_SECRET` for the admin Worker as Worker secrets.
- Changed the add Worker Turnstile check to fail closed when `TURNSTILE_SECRET_KEY` is missing.
- Removed the built-in default administrator email/password from auth initialization. A first-time database seed can create an administrator only when both `ADMIN_INITIAL_EMAIL` and `ADMIN_INITIAL_PASSWORD` are supplied; the initial password must be at least 12 characters. Remove these two bootstrap variables after the first successful initialization.
- Added an `EMAIL_WORKER_TOKEN` check to the email Worker endpoint. Configure the same high-entropy token as a secret in the email Worker and in each caller Worker.
- Removed the auth endpoint's verification-code value from its console logging.

## Required secret handling

Values that were previously configured as plain-text Worker variables must be migrated to Cloudflare Worker Secrets and rotated where appropriate. In particular:

- `JWT_SECRET` on add, admin, app and auth Workers.
- `SLIDER_SECRET` on the admin Worker.
- `TURNSTILE_SECRET_KEY` on add and admin Workers.
- `EMAIL_WORKER_TOKEN` on every caller and the email Worker.
- Provider credentials such as `AI-API-KEY`, `NVIDIA_API_KEY`, `SENSENOVA_API_KEY` and `RESEND_API_KEY`.

Do not paste real values into Git, issue comments, logs or this repository. If a value was previously exposed in source or configured as plain text, rotate it rather than merely moving the same value.

## Notes

- The repository is public. Treat all committed files as publicly readable.
- No D1/KV data or production secret values are included.
- The email Worker hardening changes its API contract: callers must send the correct `x-internal-token` header.
- The Worker snapshots are compiled bundles, not a substitute for the original source and test suite. Review before deploying.
