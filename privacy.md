# REWIND for Hevy — Privacy Notice

**Effective: 25 December 2026**
Contact: muhammadabdillah825@gmail.com

REWIND for Hevy ("REWIND") is an independent companion app. It is not operated,
endorsed, or sponsored by Hevy. REWIND does one job: it keeps a version history
of your Hevy routines so you can see exactly what changed and restore an earlier
version after previewing and approving it.

## What REWIND accesses

Only after you approve REWIND on Hevy's OAuth screen. REWIND's registered
scopes are exactly two:

- **modify-routine** — read your routines, and write a routine back **only**
  when you preview and explicitly approve restoring a stored version of that
  same routine.
- **read-exercise** — exercise information so version diffs are readable. In
  the current build, exercise names are read from the routine data Hevy
  returns; REWIND does not call a separate exercise endpoint.

The only Hevy API calls REWIND makes are: list your routines
(`GET /v1/routines`, paged 10 at a time), read one routine
(`GET /v1/routines/{id}`) for a restore preview, and update that same routine
(`PUT /v1/routines/{id}`) after your approval. Hevy's OAuth response also
returns your Hevy user ID and username, which REWIND stores to recognise your
account. Your profile picture is not stored.

REWIND does **not** request or access workout history, body measurements,
profile details, email address, heart rate, payment data, or your password.

## What REWIND stores, and where

For each connected user, one record in Cloudflare Workers KV (the hosting and
storage provider for REWIND's backend), keyed by a hash of your Hevy user ID
and isolated from every other user:

- your Hevy user ID and username, and when you connected;
- routine snapshots: the routine exactly as Hevy's read API returns it, with a
  timestamp, the reason it was taken (connect, scheduled check, manual,
  pre-restore, post-restore), and a content hash;
- your OAuth access and refresh tokens, **encrypted at rest with AES-256-GCM**.
  The encryption key and the app's client secret exist only in the backend's
  server environment — never in the browser, the public repo, screenshots, or
  logs.

Your browser holds only a signed session cookie (HttpOnly, Secure,
SameSite=Lax, 30 days) on the backend domain. No token ever reaches the
browser. The public demo page uses labelled sample data, sets no cookies, and
contains no analytics or trackers.

## Polling

Hevy offers no routine-change webhook, so while you are connected REWIND
checks your routines for changes every 15 minutes. A snapshot is stored only
when a routine's content hash actually changed; unchanged routines store
nothing new. You can also take a snapshot manually at any time.

## Retention

- At most the **100 most recent versions per routine** are kept; when a new
  version is added beyond that, the oldest versions are pruned automatically.
- Otherwise, snapshots are kept while you stay connected, until you disconnect
  or ask us to erase them.
- REWIND keeps no backups of its own.

## Your controls: export, delete, disconnect

- **Export** — while connected, `GET /api/export` on the backend returns
  everything REWIND stores about you as JSON (account identifiers, connection
  time, and all routine snapshots). OAuth tokens are excluded.
- **Disconnect / delete** — disconnecting (`POST /api/disconnect`) deletes
  your entire stored record from active systems immediately: tokens,
  snapshots, and account identifiers. Polling stops, because there is nothing
  left to poll with. Disconnecting deletes nothing inside Hevy itself, and a
  routine you previously restored stays as restored. You may also revoke
  REWIND's access from your Hevy account settings at any time.
- There is no per-snapshot delete button in this version; disconnect deletes
  everything at once. For any other erasure or access request, email the
  contact above and it will be handled without undue delay.

## Known data limitation (stated plainly)

Hevy's routine read API does not return routine notes, so REWIND cannot
capture them and a restore does not write notes back. Set RPE values are
likewise outside Hevy's routine write schema and are not restored. Everything
else in the write schema — title, folder, exercises, supersets, rest timers,
sets, reps, weights, distances, durations, rep ranges — is restored exactly as
previewed. The restore preview shows the exact payload that will be written,
and a snapshot of the current routine is taken immediately before any write,
so every restore can itself be undone.

## What REWIND never does with your data

- Never sold, rented, or shared with advertisers; no ads, no ad profiles.
- Never sent to any AI provider. REWIND has no AI feature.
- Never used to train models.
- Never combined with other users' data — no cross-user statistics,
  benchmarks, or leaderboards, anonymised or otherwise.
- Shown only to you, the authorising user. There is no sharing feature.
- Never used to mirror your training in a replacement tracker; snapshots exist
  solely to give your own routine back to you.

## Service providers

- **Cloudflare** (Workers + KV) — hosts the backend and stores the per-user
  record described above.
- **GitHub Pages** — hosts the static demo page only; it receives no account
  data.
- **Hevy** — the source of your routine data, under Hevy's own terms and
  privacy policy.

No other recipients.

## Lawful basis and your rights

Processing is based on your consent, given on Hevy's OAuth screen. You can
withdraw it at any time by disconnecting, which also erases your stored data
as described above. You may request access, export, correction, or erasure via
muhammadabdillah825@gmail.com. (Correction of routine content itself happens
in Hevy; the next snapshot then reflects it.) REWIND is for Hevy account
holders and is not directed at children.

## Security

HTTPS everywhere; OAuth authorization codes are single-use and state-checked
(state expires after 10 minutes); token exchange happens server-side only;
access tokens are short-lived and refresh tokens rotate, with each new refresh
token saved before use; error messages are sanitised so token-shaped strings
are never echoed back.

## Changes

If REWIND's features, permissions, data, recipients, or purposes change
materially, the change will be submitted for Hevy's review before activation,
and this notice will be updated with a new effective date.

## Contact

muhammadabdillah825@gmail.com
