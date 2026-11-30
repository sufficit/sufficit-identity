# Fleet N1 telephony client: narrow global grants per customer

Date: 2026-11-30. Operator request: telephony responsibility boundary (Fleet stops duplicating the
Endpoints API; the support agent calls Endpoints MCP with a token restricted to one customer).

## Change

Production database `identity`, table `applications`, client `9c2ee830-2b3e-40cd-96ee-f49787ecd287`
("Fleet N1 customer-scoped telephony", row `f2fa66e1-370e-4c3c-8f72-52c8bf5a2472`): added
`"identity:client:entitlement-narrow-global": true` with `JSON_MERGE_PATCH` (one row affected). No
management API edits client properties, hence SQL. Identity restarted node by node (eveo, apoint,
castrum) to drop the OpenIddict application cache; `/health/ready` 200 on each, login page 200.

## Why

The client is bound to system user `3fed31a6-335c-4ed9-a66b-b94d6bd6f316`, which holds global
`telephonyclient`, `dialplanupdate` and `telephonyadmin` grants plus one customer grant. A token
requested with `entitlement_context` drops global grants unless the client opts in; with the opt-in
they are issued for the requested customer only. None of the three keys is a self-context
entitlement (only `aiuser` is), so narrowing is pure attenuation. See
[USAGE-CONTEXT-RESTRICTED-TOKENS](../usage/USAGE-CONTEXT-RESTRICTED-TOKENS.md).

## Effect and rollback

No effect until a token request carries `entitlement_context` (Fleet change in the same rollout).
Rollback: `JSON_REMOVE(properties, '$."identity:client:entitlement-narrow-global"')` on the same row
and restart the nodes.
