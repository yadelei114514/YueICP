# YueICP

YueICP is an ICP filing / site registration application built on Cloudflare Workers, D1, KV and a Pages frontend.

## Repository contents

This repository contains **sanitized snapshots recovered from the deployed Cloudflare Worker bundles**:

| Directory | Purpose |
| --- | --- |
| `workers/yueicp-add` | Public application submission API |
| `workers/yueicp-admin` | Administration API |
| `workers/yueicp-app` | User application API |
| `workers/yueicp-auth` | Authentication API |
| `workers/yueicp-email` | Internal email delivery API |

These are compiled/deployed Worker snapshots, not the original source project. The original Pages frontend and Pages Functions are not included. The Pages Functions bundle could not be recovered through the Worker script API.

## Important status

- These repository changes have **not** been deployed to Cloudflare.
- No production Worker, D1 database, or KV namespace was modified by this repository publishing operation.
- The snapshots include security hardening edits. Review them and reconstruct the original source/build pipeline before using them as a production release.
- Real Cloudflare IDs, credentials, database contents and KV contents are intentionally excluded.

## Setup

1. Review [Deployment](docs/DEPLOYMENT.md).
2. Copy the relevant `wrangler.example.toml` to `wrangler.toml` and replace placeholder resource IDs.
3. Configure secrets using `wrangler secret put NAME`; never commit secret values.
4. Configure D1 and KV bindings to match the existing Cloudflare resources.
5. Run tests and review diffs before any deployment.

See [SECURITY.md](SECURITY.md) for required secret migration and security notes.
