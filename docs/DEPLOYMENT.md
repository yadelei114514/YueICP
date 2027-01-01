# Deployment and configuration

These files are sanitized snapshots of deployed Worker bundles. They are provided for inspection and source recovery, not as a verified production release. Do not deploy them directly without reviewing the code and restoring the project's build/test process.

## Cloudflare resources

Configure the existing D1 and KV bindings using the IDs from your own Cloudflare account. The example TOML files intentionally contain placeholders.

- D1 binding: `DB` (database name: `yueicp-db`)
- KV bindings where used: `RATE_LIMIT`, `QUERY_CACHE`

Never commit account IDs, D1/KV namespace IDs, or secret values.

## Worker secrets

Use `wrangler secret put NAME` from each Worker directory. Required names:

| Worker | Secret names |
| --- | --- |
| `yueicp-add` | `JWT_SECRET`, `TURNSTILE_SECRET_KEY`, `EMAIL_WORKER_TOKEN` |
| `yueicp-admin` | `SLIDER_SECRET`, `JWT_SECRET`, `TURNSTILE_SECRET_KEY`, `EMAIL_WORKER_TOKEN`, and any configured AI provider keys |
| `yueicp-app` | `JWT_SECRET`, `EMAIL_WORKER_TOKEN` |
| `yueicp-auth` | `JWT_SECRET`, `EMAIL_WORKER_TOKEN` |
| `yueicp-email` | `EMAIL_WORKER_TOKEN`, provider credentials required by the mail integration |

The `EMAIL_WORKER_TOKEN` value must match between the email Worker and its callers. Use a long random value.

## First-time administrator bootstrap

Only when initializing a brand-new auth database, set `ADMIN_INITIAL_EMAIL` and `ADMIN_INITIAL_PASSWORD` as temporary environment variables for the first initialization. The password must be at least 12 characters. After the first successful initialization, remove both bootstrap variables. Do not use these variables to reset an existing administrator.

## Local development

Copy `config/.dev.vars.example` to the appropriate local `.dev.vars` file and replace placeholders locally. The actual `.dev.vars` file is ignored by Git.

## Production status

Publishing this repository did not deploy any Worker and did not change production D1/KV resources. Before deploying, compare each binding and route with the existing Cloudflare configuration, run endpoint tests, and plan rollback.
