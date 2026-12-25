# SPIDER-API

The shared SPIDER-MD media and utility backend. Deploy this service once for the SPIDER-MD project; individual bot forks call its limited public endpoints and do not need the backend's API or Supabase credentials.

## Central service configuration

Keep these values only on the SPIDER-API Render service:

- `API_KEY` — required by legacy authenticated routes.
- `SUPABASE_URL` — the existing Supabase project URL.
- `SUPABASE_SECRET_KEY` — private server-side key used for Storage and the shared audio library.
- `GITHUB_TOKEN` — optional, central-only GitHub token used by the update-check proxy to avoid unauthenticated GitHub rate limits.

Never copy these values into SPIDER-MD forks or commit them to GitHub. SPIDER-MD deployers do not need any of these backend credentials.

## Public endpoints for SPIDER-MD forks

These endpoints do not require an API key. They have per-IP rate limits and global concurrency limits:

- `GET /api/public/youtube/video?url=YOUTUBE_URL` — download a single YouTube video for the Spotify video option.
- `POST /api/public/url/upload` — upload supported media to the existing Supabase Storage bucket and return a shareable URL. Multipart field: `media`.
- `GET /api/public/github/compare?repo=owner/repo&base=COMMIT_SHA&head=BRANCH` — return the latest commit and commit list for the owner-only `.update` command. Responses are cached briefly.

The existing authenticated endpoints remain protected by `x-api-key`. Public endpoints are deliberately narrow; do not add general-purpose proxy, arbitrary URL-fetch, or arbitrary file-hosting routes.

## Deployment

The existing Render service uses the repository's Dockerfile and automatically deploys from `main`. Keep the service's existing `API_KEY`, `SUPABASE_URL`, and `SUPABASE_SECRET_KEY` settings unchanged. If GitHub update checks reach rate limits, add one maintainer-owned `GITHUB_TOKEN` to this central service's Render Environment; this is not a setting for bot deployers.

## Limits

Public YouTube video requests are limited to 6 per IP per 10 minutes and 2 concurrent downloads. Public URL uploads are limited to 8 per IP per hour and 2 concurrent uploads. GitHub comparisons are limited to 90 per IP per minute and cached for 60 seconds. Limits are process-local and reset when the service restarts.
