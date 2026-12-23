# Cluster rolling deployment

The three production Identity nodes must be changed as one controlled
operation. A per-host lock in `activate-release.sh` protects a single restart,
but it cannot prevent two operators from publishing different releases to the
cluster at the same time. Build, prepare and activate through the versioned
wrappers:

```bash
helpers/package-release.sh /protected/releases
helpers/prepare-cluster-release.sh \
  <archive> <release-name> <commit-sha>
helpers/activate-cluster-release.sh <release-name> <commit-sha>
```

`package-release.sh` refuses a dirty worktree and creates an archive containing
the exact `REVISION`, binaries, helpers and static assets. It fails if a
top-level `appsettings*.json` or `certificate*.pfx` enters the archive.

`prepare-cluster-release.sh` verifies the archive and helper SHA-256 on every
node, rejects unsafe archive paths and extracts to a temporary directory. It
then copies the exact top-level `appsettings*.json` set from that node's active
release without printing or routing configuration values through the operator
workstation. The candidate becomes visible only after those checks pass.

The prepared release is placed at the same path on each node:
`/opt/sufficit-identity.releases/<release-name>`. The release should contain a
`REVISION` file with the exact commit SHA. Until all packaging paths provide
that file, the wrapper accepts a legacy release name containing the expected
SHA, but that fallback is only an identity check on the directory name.

The wrapper:

1. takes a local lock and a shared `flock` lease on the coordinator (the first
   host by default), so a second invocation fails closed instead of racing;
2. verifies the candidate revision, rejects configuration symlinks and compares
   the candidate configuration hashes/names with the active release before
   changing anything;
3. with a [traffic hook](#taking-each-node-out-of-the-load-balancers), drains
   the node; calls the existing `activate-release.sh` one node at a time,
   preserving its health check and per-node rollback; then restores it; and
4. verifies service state, `/health`, `/health/ready`, certificate SHA-256 and
   JWKS SHA-256 on all nodes. If a later node or the uniformity gate fails,
   nodes changed by this invocation are rolled back in reverse order.

Connection and host selection are controlled without putting credentials in
the repository:

```bash
export IDENTITY_PRODUCTION_HOSTS='app-node-1.example.com,app-node-2.example.com,app-node-3.example.com'
export IDENTITY_HEALTH_HOST=identity.example.com
export IDENTITY_SSH_USER=root
export IDENTITY_SSH_PORT=26492
export IDENTITY_SSH_KEY=/protected/path/identity-deploy-key
export IDENTITY_COORDINATOR_HOST=app-node-1.example.com
```

## Taking each node out of the load balancers

HAProxy only notices a restart after several failed health checks (about six
seconds with the default interval), and users receive `502` meanwhile. Set a
traffic hook so each node leaves the balancers before its restart and returns
once they consider it healthy, before the next node is touched:

```bash
export IDENTITY_TRAFFIC_HOOK="$PWD/helpers/haproxy-traffic.py"
export IDENTITY_BALANCER_SERVERS='app-node-1.example.com=proxy-1.example.com/back-identity/node-1,app-node-2.example.com=proxy-1.example.com/back-identity/node-2'
helpers/haproxy-traffic.py status app-node-1.example.com
```

List every balancer that sends traffic to the node. `status` only reads; run it
for each node before a rollout. The hook refuses to drain when a balancer has no
other available server, never touches a server under maintenance, and does not
change the HAProxy configuration: a reload discards the state. If the hook
refuses, the node is not restarted and nodes already changed are rolled back.
An interrupted rollout tries to restore the node; confirm with `status` and, if
it is still `draining`, run `helpers/haproxy-traffic.py restore <node>`.

Long-lived connections, such as open Blazor pages, still end at the restart and
reconnect to another node. A rollout with a single node available has no
alternative node, so the hook refuses it; without the hook the previous
behavior applies.

To inspect an already running cluster without changing it:

```bash
helpers/verify-production-cluster.sh <commit-sha>
```

The verifier uses the first node's certificate and JWKS digests as the
baseline. Set `IDENTITY_EXPECTED_CERT_SHA256` and
`IDENTITY_EXPECTED_JWKS_SHA256` when an audited release requires explicit
pins. A host that cannot be reached, is not ready, has a different revision or
publishes a different signing/certificate digest makes the command fail.

Do not call `activate-release.sh` directly for a multi-node production
rollout; that bypasses the cluster lease and can recreate the race this
runbook is intended to remove. The existing helper remains available for a
single-node emergency rollback or a configuration-only restart.

An intentional production configuration change is a separate audited
operation. Apply it to the active releases on all nodes first, verify the
cluster, and only then package/prepare application code. Do not place a changed
configuration inside an application archive: preparation deliberately replaces
it with the currently active per-node configuration.
