# TLA+ Formal Specifications — OvertCMS Core

These TLA+ modules formally model and exhaustively verify the core safety invariants of `overt-cms-core`:

- [`EntryLifecycle.tla`](./EntryLifecycle.tla) — Entry status machine (`draft`, `scheduled`, `published`, `archived`, `trashed`), timestamp/snapshot invariants, `SnapshotPublished` reference hygiene, active slug uniqueness, and atomic multi-entry swaps (`ImportEntriesAtomic`).
- [`AuthSessionFamily.tla`](./AuthSessionFamily.tla) — Operator setup token bootstrap (`OVERTCMS_SETUP_TOKEN`), per-project CMS seat limits and pending-invite reservations (`OVERTCMS_MAX_USERS`), last-owner protection, and refresh-token rotation family replay revocation.
- [`IdempotencyLease.tla`](./IdempotencyLease.tla) — Actor-scoped idempotency key claims, monotonic fencing tokens, lease expiration and heartbeat renewal, transient error release vs. deterministic response caching, and at-most-once commit guarantees.

## Running TLC

Download `tla2tools.jar` from [tlaplus/tlaplus releases](https://github.com/tlaplus/tlaplus/releases) and run with Java 17+:

```bash
for spec in EntryLifecycle AuthSessionFamily IdempotencyLease; do
  java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC \
    -deadlock -workers auto \
    -config "specs/tla/${spec}.cfg" "specs/tla/${spec}.tla"
done
```
