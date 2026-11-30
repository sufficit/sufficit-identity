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
  omitted) and optional `lifetimeSeconds`, and returns:
  - `url`: `/management/tokens?action=issue&purpose=…&lifetimeSeconds=…&capability=…`;
  - `nextStep`: send the link, the user confirms and pastes the token back in
    the chat (plain text is the intended use of a temporary token), then call
    `/api/...` with it.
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
  no Vault hand-off, and the three refusal messages.
- Full suite: 2191 passed, 20 skipped, 0 failed.

## Follow-up (same day)

The first version also returned a personal Vault entry for the delivery. The
owner decided a temporary token is used in plain text in the conversation, so
the Vault hand-off was removed from the tool and from both skills.
