# SPIDER-API

The shared SPIDER-MD media and utility backend. Deploy this service once for the SPIDER-MD project; individual bot forks call its limited public endpoints and do not need the backend's API or Supabase credentials.

## Central service configuration

Keep these values only on the SPIDER-API Render service:

- `API_KEY` — required by legacy authenticated routes.
- `SUPABASE_URL` — the existing Supabase project URL.
- `SUPABASE_SECRET_KEY` — private server-side key used for Storage, the shared audio library, and WhatsApp session storage.
- `SESSION_ENCRYPTION_KEY` — the same 64-character hexadecimal AES-256-GCM key configured on the pairing service; central-only, used to decrypt and re-encrypt WhatsApp credentials and Signal keys.
- `GITHUB_TOKEN` — optional, central-only GitHub token used by the update-check proxy to avoid unauthenticated GitHub rate limits.

Never copy these values into SPIDER-MD forks or commit them to GitHub. SPIDER-MD deployers do not need any of these backend credentials. The `SESSION_ENCRYPTION_KEY` value must exactly match the key on the BLIX-XER pairing service; never expose it to bot forks.

## Public endpoints for SPIDER-MD forks

These endpoints do not require an API key. They have per-IP rate limits and global concurrency limits:

- `GET /api/public/youtube/video?url=YOUTUBE_URL` — download a single YouTube video for the Spotify video option.
- `POST /api/public/media/mp3` — convert uploaded audio/video to MP3 with SPIDER-MD cover art. Multipart field: `media`; maximum upload size 50 MB and maximum media duration 30 minutes.
- `POST /api/public/audio/enhance` — enhance an uploaded audio file with noise reduction, tonal filtering, loudness balancing and peak limiting. Multipart field: `media`; maximum upload size 50 MB and maximum audio duration 30 minutes.
- `POST /api/public/url/upload` — upload supported media to the existing Supabase Storage bucket and return a shareable URL. Multipart field: `media`.
- `GET /api/public/github/compare?repo=owner/repo&base=COMMIT_SHA&head=BRANCH` — return the latest commit and commit list for the owner-only `.update` command. Responses are cached briefly.

The existing authenticated endpoints remain protected by `x-api-key`. The WhatsApp session endpoints use the private Session ID as a bearer credential and verify that the matching session is connected and its Session ID was delivered. Each bot instance must acquire a database-backed runtime lease before restoring credentials, renew it while running, and release it during shutdown. Restore and credential/key writes require the matching lease owner, preventing two deployments from using and mutating the same WhatsApp authentication state concurrently. Lease conflicts return HTTP 409, and leases expire automatically if a process crashes. These endpoints also apply per-IP rate limits. They return session data only over HTTPS and never expose Supabase credentials or the encryption key to bot deployments. Public endpoints are deliberately narrow; do not add general-purpose proxy, arbitrary URL-fetch, or arbitrary file-hosting routes.

## Deployment

The existing Render service uses the repository's Dockerfile and automatically deploys from `main`. Keep the service's existing `API_KEY`, `SUPABASE_URL`, and `SUPABASE_SECRET_KEY` settings unchanged. Add `SESSION_ENCRYPTION_KEY` using the exact existing value from the pairing service. This is a one-time central administrator setting; do not add it to the SPIDER-MD Render Blueprint or ask bot deployers for it. If GitHub update checks reach rate limits, add one maintainer-owned `GITHUB_TOKEN` to this central service's Render Environment; this is not a setting for bot deployers.

## Limits

Public YouTube video requests and public MP3 conversions are each limited to 6 per IP per 10 minutes and 2 concurrent operations. Public URL uploads are limited to 8 per IP per hour and 2 concurrent uploads. GitHub comparisons are limited to 90 per IP per minute and cached for 60 seconds. Limits are process-local and reset when the service restarts.

### Public audio effects

`POST /api/public/audio/effect` accepts multipart form data with:
- `media`: an audio file
- `effect`: one of `bass`, `slow`, `slowmo`, `blown`, `deep`, `volume`, `fast`, `fat`, `nightcore`, `reverse`, `squirrel`, `echo`, `whisper`, `tremolo`, `pitch`, `underwater`, `distort`, `reverb`, `robot`, or `chipmunk`

The endpoint is public and rate-limited, accepts audio uploads up to the shared upload limit, and returns an MP3. The separate `POST /api/public/audio/enhance` endpoint remains available for noise reduction and loudness balancing.
