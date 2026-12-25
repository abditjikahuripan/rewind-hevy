# REWIND for Hevy — Privacy Notice
Effective: [deploy date]. REWIND is an independent companion app, not operated or endorsed by Hevy.

## What we access (and what we never touch)
With your approval on Hevy's OAuth screen, REWIND requests exactly two scopes:
- **modify-routine** — read your routines/folders and, only when you approve a restore preview, write the exact routine version you selected back to the same routine.
- **read-exercise** — exercise names/templates so diffs are readable.

We do **not** request workout history, body measurements, profile, email, heart rate, payment, or password data. No AI provider receives your data. Your data is never used to train models, never sold, never combined with other users' data, and never shown to anyone else.

## What we store
- OAuth tokens, encrypted at rest (AES-256-GCM), server-side only. Never in the browser, repo, or logs.
- Snapshots of your routines (the version history itself), stored per-user, isolated from every other user.
- An activity log of restores you approved.

## Retention & your controls
- Up to 100 unnamed versions per routine; named snapshots are kept until you delete them.
- **Export**: download everything we store about you at any time (tokens excluded).
- **Delete**: remove snapshots, or disconnect — disconnect deletes your tokens and all stored data from active systems without undue delay.
- Polling: Hevy has no routine-change webhook, so REWIND checks for routine changes every 15 minutes while connected. Unchanged routines store nothing new.

## Lawful basis & rights
Processing is based on your consent (OAuth approval), which you can withdraw anytime by disconnecting. You may request access, correction, export, or erasure via the contact below; erasure is also self-service in-app.

## Contact
[developer contact email — set before deploy]
