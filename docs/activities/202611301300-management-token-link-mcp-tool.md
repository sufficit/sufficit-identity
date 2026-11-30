# MCP tool `management_token_link`

Date: 2026-11-30 13:00 -03.

## Problem

Agents with weaker models could not hand the user a pre-filled temporary
management-token link. A Genius session searched its skill catalog three times
for the flow, found nothing (the only guidance lived in this repository's
`.claude/skills`), sent the personal Vault entry link instead, then the bare
`/management/tokens` page without any query string.

## Change

- New MCP tool `management_token_link` (`src/management/Mcp/ManagementTokenMcpTools.cs`):
  takes `purpose`, `capabilities` (array or CSV; the `identity.` prefix may be
  omitted) and optional `lifetimeSeconds` / `vaultEntry`, and returns:
  - `url`: `/management/tokens?action=issue&purpose=…&lifetimeSeconds=…&capability=…`;
  - `vault.url` / `vault.secretName`: the personal Vault entry
    (default `identity/management/temporary-token`) where the user pastes the
    token, so it never travels through chat;
  - `nextStep`: the exact order to send the links and how to read the token
    back (`vault_resolve`).
- Validation mirrors the issuance page so the agent gets a correction instead
  of a refused link: unknown names come back with same-resource suggestions
  and the full catalog; `identity.management` is explained as a scope;
  `identity.tokens.issue` / `.revoke` are refused as non-delegable; lifetime
  and capability count follow `TemporaryOperatorToken` options.
- The tool issues nothing. The human still reviews and confirms on the page.
- `.claude/skills/identity-temporary-token` now points to the tool first.
- Genius catalog skill: `sufficit-ai-skills` `skills/sufficit/sufficit-identity-temporary-token`.

## Validation

- `IdentityMcpTests.ManagementTokenLink`: pre-filled URL, normalization,
  Vault link, and the three refusal messages.
- Full suite: 2191 passed, 20 skipped, 0 failed.
