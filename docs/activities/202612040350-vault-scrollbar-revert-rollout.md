# Publish the Vault scrollbar revert

- [x] Verify the running cluster and prepare the exact revision approved for rollout.
- [x] After CI and CodeQL pass, prepare and activate the candidate sequentially.
- [x] Verify all nodes, the public Vault stylesheet, and the signed-in Management navigation.
- [x] Archive the deployment evidence.

Deployed `89315e49` using the cluster wrappers, with revision
`c185c19b` as the rollback baseline. No database migrations were run. The archive was built from a clean detached checkout.

The three nodes reported Healthy and Ready on `c185c19b` before preparation.
The new archive's Vault stylesheet matches the stylesheet before the scrollbar
change byte for byte.

[CI](https://github.com/sufficit/sufficit-identity/actions/runs/47283405253)
and [CodeQL](https://github.com/sufficit/sufficit-identity/actions/runs/47283405417)
passed for `89315e49`. Release `20261204T064718Z-89315e4` was activated in
order on eveo-apps, castrum-apps, and apoint-apps. All three reported Healthy
and Ready with the previous certificate and JWKS digests. Direct-node health
checks briefly returned HTTP 502 during their respective restarts and recovered
before the rollout advanced.

The Vault stylesheet served publicly matched the pre-adjustment source exactly.
The signed-in browser opened Vault with the original document overflow setting
and Management with four SUI navigation groups. Public health, readiness, OIDC
discovery, and login returned HTTP 200 after activation.
