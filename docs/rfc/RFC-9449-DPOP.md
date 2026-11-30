# RFC 9449 — Demonstrating Proof of Possession (DPoP)

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **B — Substantial** |
| Origin | In-house — OpenIddict 7.x does not implement DPoP |
| Spec | https://www.rfc-editor.org/rfc/rfc9449 |

This is the extension with the most in-house code in the repository: 37
references to the RFC in `src/sts/Dpop/`.

## Components

| File | Role |
|---|---|
| `DpopProofValidator.cs` | Validation of the JWT proof |
| `DpopTokenHandlers.cs` | `AttachDpopConfirmation`, `AttachDpopTokenType`, `ExtractDpopUserInfoToken`, `ValidateDpopAccessTokenProof` |
| `DatabaseDpopReplayCache.cs` | Persisted, atomic `jti` cache |
| `DistributedDpopReplayCache.cs` | Distributed layer |
| `DatabaseDpopNonceStore.cs`, `DistributedDpopNonceStore.cs` | Nonce issuance and validation |
| `DpopValidationHandlers.cs` | Token validation side |

Registered in `src/sts/Features/DpopProtocolFeature.cs#AttachDpopConfirmation.Descriptor` and
`src/sts/Features/DpopProtocolFeature.cs#IAtomicDpopReplayCache`.

## Proof validation

Actual order in the code (`src/sts/Dpop/DpopProofValidator.cs`):

| # | Check | § |
|---|---|---|
| 1 | `typ` exactly `dpop+jwt` | 4.2 |
| 2 | `alg` restricted to `ES256` or `RS256`, matching what discovery advertises | 4.2 |
| 3 | Public key extracted from the `jwk` header; signature verified against it | 4.3 |
| 4 | `htm` equal to the HTTP method, case-sensitive comparison | 4.3 |
| 5 | `htu` equal to the URL without query or fragment | 4.3 |
| 6 | `iat` at most 60 s in the future and within the `jti` cache window | 4.3 |
| 7 | `exp` present and in the future | — |
| 8 | `jti` unseen, checked against the persisted cache | 4.3 |
| 9 | `ath` = base64url(SHA-256(access_token)) when a token is present | 4.2 |
| 10 | `nonce` equal to the one issued, when required | 8 |

Step 6 matters: relying only on the `jti` cache would leave a captured proof
usable until the cache entry expired. The time window closes that off.

## Replay across replicas

The `jti` cache is **not** in-memory by default: `DatabaseDpopReplayCache` is
registered as `IAtomicDpopReplayCache` and persists to `dpopreplayentries`
(`src/sts/Features/DpopProtocolFeature.cs#DatabaseDpopReplayCache`). There is an in-process
implementation, but the constructor that uses it emits a warning that it is
unsafe in a multi-replica setup. With three nodes sharing the database,
replay is blocked across all of them.

## Nonce dance

In `TokenGrantDispatcher.DispatchAsync` (`src/sts/Grants/TokenGrants.cs`),
when `Dpop:RequireNonce`:

1. The nonce partition is `path | client_id | key thumbprint`
   (`BuildDpopNoncePartition`). Anonymous traffic does not rotate another
   client's challenge.
2. If the presented nonce is not valid, the proof is validated **without**
   the nonce; only a cryptographically valid proof receives a new nonce,
   returned in `DPoP-Nonce` with the `use_dpop_nonce` error.

## Token binding

| Moment | Behavior |
|---|---|
| Issuance | `cnf.jkt` attached by `AttachDpopConfirmation`; `token_type` becomes `DPoP` |
| Refresh | The **original** binding is preserved; the token cannot be rebound to another key (`UserTokenGrantsHandler`) |
| Authorization code | Under FAPI 2.0, `dpop_jkt` authenticated at PAR is preserved in the code's principal (`AuthorizationController.cs`) |
| Delegated device credential | RFC 8693 exchange binds the delegate's refresh token to the `dpop_jkt` the caller names, without a proof from that key; the first refresh by the device must prove it (see [RFC-8693-TOKEN-EXCHANGE.md](RFC-8693-TOKEN-EXCHANGE.md)) |
| Userinfo | `ExtractDpopUserInfoToken` + `ath` verification |
| Conflict with mTLS | Rejected by `RejectCombinedDpopAndMtlsSenderConstraints` |

## Bound subject-token exchange

The provider's token-exchange policy requires a proof from the subject token's
`cnf.jkt` key with `ath` over the original token string. This applies RFC 9449's
hash/binding checks to this exchange profile; RFC 9449 alone does not specify a
complete RFC 8693 exchange profile.

`CaptureDpopWireToken` captures that string before reference-token resolution,
separately for each validation context (subject and actor must not overwrite each
other). Successful signature, request, hash, binding and replay validation is
handed to the dispatcher through a private, single-consumption HTTP-context item.
It is never a token claim or cross-request cache. The dispatcher still enforces
its nonce partition and challenge. A second HTTP request with the same proof
still reaches the replay guard and is rejected.

`TokenExchangeSubjectTokenTests` covers holder success, output binding, foreign
keys, absent/incorrect hashes, repeated proof refusal, fresh proof acceptance and
the nonce challenge/retry. Source rules: [RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3)
and [§8](https://www.rfc-editor.org/rfc/rfc9449.html#section-8).

## Configuration

| Key | Default | Effect |
|---|---|---|
| `Dpop:Enabled` | `false` | Turns on the extension and its discovery advertisement |
| `Dpop:RequireForAllClients` | `false` | Proof mandatory for everyone |
| `Dpop:RequireNonce` | `false` | Activates the nonce dance |

## Gaps

- No mandatory proof per client: the requirement is global or via the FAPI
  profile.
- `dpop_bound_access_tokens` as per-client metadata (§5.2) is not registered.

## Tests

`DpopTests`, `SenderConstraintTests`, `DistributedStoreTests`,
`FapiJarmTests`, `DelegatedCredentialTests`.
