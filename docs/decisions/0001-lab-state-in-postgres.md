# 1. Lab state in Postgres

Date: 2026-12-07. Status: accepted.

## Context

The lab kept users, passkeys, sessions, pending challenges and OIDC requests in process memory. Every deploy, eviction or crash forgot all of them: returning users failed with "unknown credential", and anyone signed in was signed out. The synthetic prober counted each one as an `unknown-credential` failure, then registered again; real users would not recover that way.

A memory store also can't make a challenge single-use across more than one replica, and it held session tokens as they were sent, so a heap dump held working cookies.

## Decision

Keep the lab's state in a Postgres instance of its own, in the `authscope` namespace:

- **One StatefulSet** (`postgres:18.7-alpine`, 1 GiB volume). An init script creates the app's role with no superuser, role or database rights, and a database that role owns. The superuser password and the app's password are separate keys of one SealedSecret.
- **Migrations in code** (`apps/lab/src/lib/db.ts`), applied at start in one transaction under an advisory lock, so two pods starting at once don't race. Every query waits for them.
- **Sessions are stored as the SHA-256 of the cookie**, never the cookie, so a copy of the database holds no working sessions.
- **Single use comes from the database**: a challenge or an OIDC `state` is spent by `delete ... returning`, so only one request can spend it, however many replicas run.
- **Readiness checks the database** (`/api/ready`), liveness doesn't (`/api/health`): an outage takes the lab out of the Service without the kubelet restarting it in a loop.
- **The same init script runs everywhere**: in the cluster, in `scripts/dev-lab.sh`'s container and in CI's end-to-end job.

The live event stream stays in memory: it's a view of what is happening, and nothing reads it after the page closes.

## Alternatives

- **SQLite on a volume**: no server to run, but it ties the lab to one pod and one node, and the public lab will need more than one.
- **Redis**: fits sessions and challenges with TTLs, but users and passkeys need relations and durability; that would mean two stores.
- **An operator (CloudNativePG)**: backups, failover and TLS, at the cost of another controller and more memory on a small cluster. The right step before real use; too much for a laptop lab now.

## Consequences

- Passkeys and sessions survive restarts and deploys: checked by deleting the lab pod while the prober ran, with no failed sign-in and no new registration.
- The lab now depends on Postgres: when it is down, the lab reports not ready, and sign-ins fail.
- No backups, no high availability, and traffic to Postgres inside the cluster is not encrypted (see [security notes](../security-notes.md)).
- The lab still runs one replica, until the event stream moves to Postgres `LISTEN/NOTIFY`.
- `scripts/seal-secrets.sh --force` makes new database passwords, which an initialized volume won't accept: delete the volume with it.
