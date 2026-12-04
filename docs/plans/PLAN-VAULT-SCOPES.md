# PLAN — One Vault tool set across scopes, and delegate partitions

Status: checkpoints 1 and 3 implemented on 2026-12-01, with the first part of 4 (scope labels) and
a per-provider delegate list in the integration broker; in production on the three nodes since
2026-12-04 (release `f87127cb`, current `3c059067`). Checkpoints 2, 5 and 6 and the cross-scope
search of checkpoint 4 remain; checkpoint 6 still needs the two-delegate verification.

[Index and delivery rules](PLAN-IDENTITY.md)

## Problem

1. **The caller has to know where a secret lives.** The Vault MCP tools default to the
   caller's personal context and reach any other context only through an explicit
   `contextId`. An agent asked "is there a credential for service X?" has to guess the
   context and query each one. The owner's requirement (2026-12-01): one tool set for the
   whole system; the agent asks the Vault, and each answer says which scope it came from.
   No per-scope and no per-agent tool variants.
2. **Delegated credentials are not isolated from each other.** A delegated credential (an
   executor acting for its owner, scope `identity.vault`) carries the owner's subject and
   reaches the owner's whole personal Vault
   ([PersonalVaultController](../../src/management/Controllers/PersonalVaultController.cs)).
   Two delegates of the same owner can read each other's entries. A consumer that stores
   delegate-owned entries under a name prefix gets a naming convention, not a boundary.

## Design

### Scopes

Every entry returned by the Vault tools carries a `scope` object. The scope kinds are
generic and say nothing about the consumer's business model:

| `scope.kind` | Context | Who reads it |
|---|---|---|
| `partition` | A partition of the owner's personal context, bound to one delegated credential | That delegate and the owner |
| `personal` | `user-<sub>` outside any partition | The owner and, by the owner's decision, the owner's delegates |
| `shared` | A named shared context | Callers authorized for that context |
| `global` | `global` | Callers holding the Vault capability |

`scope` also carries `contextId`, a short `description` ("Entries that belong to this
delegated credential only", "Your personal Vault", …) and, for `shared`, the context's
display name when one exists.

### One tool set, scope as data

The six existing tool names stay (`vault_list`, `vault_get_info`, `vault_resolve`,
`vault_save`, `vault_delete`, `vault_prepare_entry`). No new tool is added.

- `vault_list` without arguments returns the entries of **every scope the caller may
  read**, each labelled with its `scope`, plus a `scopes` summary (kind, description,
  entry count, and whether the caller may write there). Optional `scope` and `query`
  arguments narrow the answer; they never widen access.
- `vault_get_info` and `vault_resolve` take a `name` and search the readable scopes in a
  fixed order: `partition`, `personal`, `shared`, `global`. The answer names the scope that
  matched. When the same name exists in more than one scope the answer lists the others
  under `alsoIn`, and `scope` selects one explicitly.
- `vault_save` writes to the narrowest scope the caller owns (`partition` for a
  partitioned delegate, otherwise `personal`) unless `scope` says otherwise. `vault_delete`
  requires the scope whenever the name is ambiguous.
- `contextId` keeps working as today, for compatibility.
- Enumeration of shared contexts needs a per-context membership rule. Today the shared
  capability is collection-wide; listing every shared context to an operator would be a
  dump. Checkpoint 2 decides the rule before any cross-context listing ships.

### Delegate partitions

- A delegated credential may carry a partition identifier, fixed when the delegation is
  issued. The value is opaque to Identity.
- Entries written by a partitioned delegate default to that partition. Storage: a reserved
  namespace inside the owner's personal context, so no schema change is needed and the
  owner still sees everything in one place.
- A partitioned delegate reads its own partition and the unpartitioned personal entries.
  It never lists, reads, writes or deletes another partition; those entries answer as
  absent, not as forbidden, so their existence is not disclosed.
- The owner (a credential without a partition) reads and manages every partition. Removing
  a delegation can remove its partition.
- The same rule applies to the personal Vault HTTP API and to the MCP tools, from one shared
  evaluator, so the two surfaces cannot drift.
- Existing entries that consumers already keep under a name prefix are not moved by
  Identity. The consumer migrates them; until then they stay ordinary personal entries.

## Open points

- Which claim carries the partition on a delegated credential, and how the issuing flow
  sets it (token exchange / delegated code flow). Must survive refresh and be bound to the
  same proof-of-possession key as the credential.
- Whether an owner may mark an unpartitioned personal entry as hidden from all delegates.
- Membership rule for shared contexts (see above).

## Checkpoints

- [x] **1 · partition claim — 2026-12-01** — The partition is the label the delegated credential
  already has (`executor_id`, RFC 8693 flow). It is now emitted in access tokens as `dcred_label`
  (never in the id_token); it was already carried across refreshes and bound to the DPoP key with
  the rest of the credential. Documented in
  [RFC-8693-TOKEN-EXCHANGE](../rfc/RFC-8693-TOKEN-EXCHANGE.md).
- [ ] **2 · scope evaluator** — One evaluator that answers "which scopes may this principal
  read / write" for both the HTTP API and the MCP tools; shared-context membership rule.
- [x] **3 · partition enforcement — 2026-12-01** — `VaultDelegatePartition`, applied by the
  personal Vault HTTP API and the Vault MCP tools. Instead of a new reserved namespace, a
  partition is "first path segment = the delegate's label": consumers already name their
  delegate-owned entries that way, so no entry has to move. Absent-not-forbidden answers, owner
  sees all. The broker's records (`integrations/oauth/`) are closed to every delegate, and the
  broker gained a per-provider list of allowed delegates
  ([broker](../architecture/ARCHITECTURE-INTEGRATION-OAUTH-BROKER.md#delegates)). Tests:
  `VaultDelegatePartitionTests`, `IntegrationDelegateRestrictionTests`.
- [ ] **4 · unified tools** — Done: every listed entry carries a `scope` label. Remaining: the
  `scopes` summary, search across every readable scope in one call, ordered resolution, `alsoIn`,
  optional `scope`/`query`; `contextId` compatibility tests. Depends on checkpoint 2.
- [ ] **5 · usage docs** — Update [USAGE-IDENTITY-MCP](../usage/USAGE-IDENTITY-MCP.md) with
  fictional examples.
- [ ] **6 · rollout** — Deploy, verify with two delegated credentials of one test owner,
  record the activity.

## Acceptance

A delegate of an owner cannot observe, by listing, resolving, timing or error type, or
writing, an entry that belongs to another delegate of the same owner. An agent finds a
credential with one `vault_list` or `vault_resolve` call without knowing its context, and
the answer states the scope. Existing callers that pass `contextId` see no change.
