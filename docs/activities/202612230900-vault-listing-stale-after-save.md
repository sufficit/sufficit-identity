# Vault listings stale after a save or delete

## Scope

Right after `vault_save`, `vault_get_info` answered "not found" and `vault_list`
omitted the entry, while `vault_resolve` returned its value. The browser entry flow
(`vault_prepare_entry`) tells agents to confirm with `vault_get_info`, so it was the
most exposed. Deleted secrets stayed listed for the same period (up to 30 seconds).

## Cause

- `VaultSnapshotCache.InvalidateSecretAsync` removed listings only from local memory.
  The copy in the distributed cache stayed valid until its TTL and the next read
  brought it back.
- A secret or listing read already in flight during a mutation could store the
  previous data after the invalidation. Signing keys had a guard, secrets did not.

## Change

- Each mutation replaces a per-context generation marker in the distributed cache.
  Shared secrets and listings carry the marker read before their database query and
  are accepted only while it matches, for every namespace filter and replica.
- A local generation counter keeps overtaken reads out of process memory, including
  those of the background refresher.
- Invalidation runs after the commit and no longer stops when the request is
  cancelled.
- Envelope property names are unchanged, so old and new replicas can run together
  during a rollout. The full guarantee needs all replicas updated.

A read that misses local memory costs one additional distributed cache lookup. If a
replica reads a database node that has not applied the write yet, the TTL is still the
limit.

## Validation

`VaultTests.SnapshotListing`: save, namespace filter, delete, overtaken reads in the
same and in another replica, shared cache reuse and shared cache outage.

## Delivery

Not deployed yet.
