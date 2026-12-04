# Management navigation and Vault scrolling in production

On 2026-12-04 the cluster activated
`20261204T063151Z-c185c19` at revision
`c185c19b40de0fc47d9c01069d08d49df075f60f`, which includes the Management
navigation migration and the desktop Vault scrollbar. The archive SHA-256 was
`87024e43e3c2a8f0c49f03e2390f66a2428e10a601676d4046ff6050524dd053`.
[CI](https://github.com/sufficit/sufficit-identity/actions/runs/47281904122)
and [CodeQL](https://github.com/sufficit/sufficit-identity/actions/runs/47281904084)
passed before activation.

The prior binary revision, `3c059067f74371e7e3efa08052174612d6c95dad`, was
preserved on each node under
`/opt/sufficit-identity.releases/legacy-20261204-3c059067f74371e7e3efa08052174612d6c95dad`.
An atomic directory exchange under the cluster and per-node locks restored
the versioned layout. The running service PIDs remained unchanged during the
conversion. The deployment wrappers inherited four configuration files per node
and activated the candidate sequentially on eveo-apps, castrum-apps, and
apoint-apps. No database migration was needed.

Direct-node health checks briefly returned HTTP 502 during restarts. All nodes
recovered and passed readiness and liveness with the same certificate and JWKS
digests as before the rollout. The public health, readiness, OIDC discovery
and login endpoints returned 200 after activation.

The signed-in Genius browser rendered four SUI navigation groups in Management.
The public Vault stylesheet matched the release artifact byte for byte. The
signed-in Vault at 1440 px had a 12 px scrollbar gutter, and the document
extended beyond the viewport. Mouse-wheel scrolling was tested in the local
Chromium fixture. The production check measured the scrollbar and used no
secret reveal or mutation.

[Cluster rollout runbook](../runbooks/RUNBOOK-CLUSTER-ROLLING-DEPLOY.md).
