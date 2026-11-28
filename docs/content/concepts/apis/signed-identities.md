---
description: >
    How kcp proves who may serve an API identity, how a holder is revoked and how the key behind an identity is replaced.
---

# Signed API identities

!!! warning
    This feature is of alpha-version quality. To use it, enable the `IdentityStatements` feature gate on every shard
    and every virtual workspace server.

An [API identity](./exporting-apis.md#apiexport-identity) names the storage of an exported API. Without this feature
the identity hash is the digest of a secret, and whoever has a copy of that secret serves the identity. A holder cannot
be revoked and the secret cannot change.

With `IdentityStatements`:

- `status.identityHash` stays fixed for the life of an identity.
- A **master key** behind the identity signs which holders may serve it.
- A holder is revoked by a newer signed statement.
- The master key can be replaced, handed to another workspace or kept outside of kcp.
- Every shard verifies these signatures itself.

A **holder** is an `APIExport` or a [`ClusterCachedResource`](./cached-resources.md). Both work the same way.

## What kcp verifies

kcp takes no claim about an identity from a status field or a condition. It takes it from a signature.

This protects an identity against:

- users and admins of other workspaces,
- copies of a secret that was replaced,
- objects restored from an older state,
- a record that was changed or added in the [cache server](../sharding/cache-server.md).

It does not protect against a shard process that is itself malicious. See [Limits](#limits).

## Two kinds of identity

| | Native | Legacy |
|---|---|---|
| Created | with the gate on | before the gate was on |
| Identity hash | digest of the first master public key | digest of `key` in the identity secret, unchanged |
| First master key | generated, or given in `spec.identity.masterKey` | derived from `key`; every holder of the secret derives the same |
| Proof of the hash | anyone can check it from the public key | none until an instance admin [certifies](#certifying-a-legacy-identity) it |

The first master public key of an identity is its **anchor**.

A legacy identity keeps working when the gate is turned on. Its holders are the same as before, nothing has to be
signed by hand, and each holder reports the condition `IdentityAnchorVerified=False` until the identity is certified.

## Who may serve an identity

A holder is a **member** of an identity, and is served, when one of these holds:

1. It proves that it has the current master key. Its controller signs that proof when the key is in its identity
   secret.
2. The current **statement** names its location: API group, resource, logical cluster and name.

A statement is signed by the current master key. It carries the full list of named holders and a **generation**.
A statement with a higher generation replaces every statement with a lower one.

Look at what a holder publishes:

```sh
kubectl kcp identity show apiexport widgets
```

```
Holder:           apiexports.apis.kcp.io/2kypza5ol6yn1nfz/widgets
Identity hash:    1ab6ca39b0d2...
Reported by kcp:  IdentityValid=True
Verified:         yes, from the signatures in status.identity
Anchor:           tQABEoEM2HWjc9cziSxs+HeWo1nqKoZjGmx286CQNWE= (the identity hash is its digest)
State:            valid
Master key:       tQABEoEM2HWjc9cziSxs+HeWo1nqKoZjGmx286CQNWE=
Transitions:      0
Generation:       1
Named holders:    1
                  apiexports.apis.kcp.io/1cnvyho7v960w6ur/widgets
This holder:      member, it proves that it has the master key
```

The command verifies the signatures itself. `Reported by kcp` is what the condition says and is shown for comparison.

## Tasks for the owner of an identity

### Let a second holder serve the identity

1. Create the second holder with the hash of the identity. It gets no secret.

    ```yaml
    apiVersion: apis.kcp.io/v1alpha2
    kind: APIExport
    metadata:
      name: widgets
    spec:
      identity:
        hash: 1ab6ca39b0d2...
    ```

    It reports `IdentityValid=False` with reason `IdentityNotMember` and serves nothing.

2. Name it on the holder that has the master key. `cluster` is the name of the logical cluster, as shown by
   `kubectl get logicalcluster cluster -o jsonpath='{.metadata.annotations.kcp\.io/cluster}'` in the workspace of the
   second holder.

    ```yaml
    spec:
      identity:
        members:
        - group: apis.kcp.io
          resource: apiexports
          cluster: 1cnvyho7v960w6ur
          name: widgets
    ```

    The controller signs a statement with the next generation. Both holders serve one identity.

Knowing the hash is not enough to join an identity. The hash is public.

!!! warning
    A holder that may serve an identity reads and writes, through its virtual workspace, the objects of every consumer
    of the identity on every shard, not only of the consumers that bound to it. Name only holders you trust with all
    of it.

### Revoke a holder

Remove it from `spec.identity.members`. The controller signs a statement without it.

- Its virtual workspace stops serving the identity.
- `APIBindings` to it report `APIExportValid=False` with reason `IdentityNotServed`. Requests for their resources
  fail with "is currently unavailable" (`500`), not with `404`: the objects are not gone.
- An older statement that still names it is ignored, wherever it is presented.

A shard stops serving the holder when the statement reaches it through the cache server.

!!! note
    A revoked holder that deletes its `APIExport` gives its consumers their resources back, with the schema as it was
    when the holder was revoked. kcp keeps serving the consumers of a deleted `APIExport`. The holder itself gains no
    access.

### Replace the master key

Annotate a holder that has the master key:

```sh
kubectl annotate apiexport widgets identity.kcp.io/new-master-key=true
```

The controller generates a new key, signs a **transition** to it with the old key and deletes the old key.
The identity hash does not change. The annotation is removed when the key is in place.

After the transition:

- A copy of the old secret in another workspace is no member any more. Name such a holder in
  `spec.identity.members` if it is to go on serving.
- The old key signs nothing for the identity.

An identity takes 16 transitions. After that only a [recovery](#recovering-an-identity) starts a new chain.

!!! warning
    Replace the master key from one holder only. Two holders of the same legacy secret that both replace the key
    before they hear of each other sign two transitions. That is a fork: nobody serves the identity until an instance
    admin recovers it.

### Hand an identity over to another workspace

1. Create the new holder with `spec.identity.hash` and name it in `spec.identity.members` of the old holder, as
   [above](#let-a-second-holder-serve-the-identity).
2. Ask the new holder for a key of its own:

    ```sh
    kubectl annotate apiexport widgets identity.kcp.io/new-master-key=true
    ```

    It offers the key in `status.identity.keyOffer`.

3. Name the successor on the old holder:

    ```sh
    kubectl kcp identity successor apiexport widgets --successor root:org:new:widgets
    ```

    The command reads the offer in the workspace of the successor and writes `spec.identity.successor`.
    The old holder signs one transition to that key.

4. The new holder has the master key. The old holder stays a named member until the new holder removes it from its
   `spec.identity.members`, and can then be deleted. A finalizer keeps the old holder until the new one stored the
   transition.

Read the offer in the workspace of the successor, as the command does. Do not copy it from anywhere else.

### Keep the master key outside of kcp

The private key never enters kcp. The controller verifies and stores what you sign; it signs nothing.

1. Generate a key:

    ```sh
    kubectl kcp identity keygen --out master.pem
    ```

    ```
    Private key:   master.pem
    Public key:    tQABEoEM2HWjc9cziSxs+HeWo1nqKoZjGmx286CQNWE=
    Identity hash: 1ab6ca39b0d2...
    ```

2. Create the holder with the public key. No secret is created.

    ```yaml
    spec:
      identity:
        masterKey: tQABEoEM2HWjc9cziSxs+HeWo1nqKoZjGmx286CQNWE=
    ```

3. Sign for the holder, and name further holders by logical cluster or workspace path:

    ```sh
    kubectl kcp identity sign apiexport widgets --key master.pem --member root:org:other/widgets
    ```

    The command signs the proof that this holder has the key, and a statement with the next generation that names
    exactly the holders given. Run it again with another list to change who is named.

4. Move to another key:

    ```sh
    kubectl kcp identity keygen --out next.pem
    kubectl kcp identity sign apiexport widgets --key master.pem --next-key next.pem
    ```

`--print` prints the signed fields of `spec.identity` instead of writing them.

Wait until a statement shows up in `kubectl kcp identity show` before you sign the next one. The command signs the
generation after the one the holder publishes; two different statements with one generation are a conflict and stop
the identity until you sign a higher generation with `--generation`.

## Consumers pin what they accepted

An `APIBinding` records the state of the identity it bound in `status.boundResources[].identityPin`.
A [`ClusterCachedResourceEndpointSlice`](./cached-resources.md) records it in `status.identityHash` and
`status.identityPin`.

A consumer accepts a later state only when it extends the pin: the same anchor, the same chain of transitions or a
longer one, no lower generation. Only a recovery with a higher counter moves the anchor.

Otherwise the consumer reports reason `IdentityPinMismatch` and does not follow. This protects a consumer when every
holder of an identity is gone and one comes back from an older backup, or with another anchor.

A `ClusterCachedResourceEndpointSlice` that accepted an identity does not serve a `ClusterCachedResource` with another
identity. A `ClusterCachedResource` that is deleted and created again gets a new identity; create its endpoint slice
again too.

## Conditions

On a holder:

| Condition | Meaning |
|---|---|
| `IdentityValid` | The holder may serve its identity. |
| `IdentityAnchorVerified` | False on a legacy identity nobody certified. Absent while the identity is not valid. |
| `IdentityIntentApplied` | Present and False when a part of `spec.identity` did not take effect. The message names the field. |

Reasons of `IdentityValid=False`:

| Reason | Meaning | Repair |
|---|---|---|
| `IdentityNotMember` | The holder has no master key and is not named. | The owner names it. |
| `IdentityUnknown` | No holder of the identity publishes an anchor. | Wait; or the hash is wrong. |
| `IdentityStatementConflict` | The master key signed two statements with one generation. | A statement with a higher generation. |
| `IdentityFork` | One master key signed two transitions. | Recovery. |
| `IdentityAnchorConflict` | Holders of an uncertified legacy identity publish different anchors. | Certification. |
| `IdentityCertificationConflict` | Two certifications name different anchors. | Recovery. |
| `IdentityRecoveryConflict` | Two different recoveries have the highest counter. | A recovery with a higher counter. |
| `IdentityVerificationFailed` | The identity secret or `spec.identity` is unusable. | See the message. |

A conflict or a fork stops every holder of the identity on every shard. The statements that prove it are kept in
`status.identity.evidence`.

## Tasks for the instance admin

### Enabling the feature gate

- Upgrade every shard before the first native identity is created. An older shard does not know the form of a native
  identity hash.
- The gate must be the same on every shard and every virtual workspace server.
- Turn it on at the root shard first, then on the other shards. Turn it off in reverse order.
- Shards with different gates work together only while the identities of the kcp system `APIExports` are legacy ones,
  as on an instance that is older than the gate. A new instance started with the gate on gives them native
  identities; a shard with the gate off cannot serve them and does not become ready.

With the gate off on a shard:

- A legacy identity is served as before.
- A native identity, and a holder that joined by hash, is not served there.
- After a master key was replaced, turning the gate off makes copies of the old legacy secret count again on that
  shard. kcp does not prevent this.

### Platform keys

A platform key certifies legacy identities and signs recoveries. Whoever has one can take over any identity of the
instance. Keep it offline.

```sh
kubectl kcp identity keygen --out platform.pem --public-out platform.pub.pem
```

Give the public keys to every shard and every virtual workspace server:

```
--identity-platform-keys-file=/etc/kcp/platform-keys.pem
```

The file holds up to 16 Ed25519 public keys as PEM blocks of type `PUBLIC KEY`. Text between the blocks is ignored.

The file must hold the same keys everywhere. Each shard publishes a digest of its keys in the annotation
`identity.kcp.io/platform-keys-digest` of its `Shard` object and compares it with the other shards:

```sh
kubectl ws use :root
kubectl get shards -o custom-columns='NAME:.metadata.name,IN SYNC:.status.conditions[?(@.type=="IdentityPlatformKeysInSync")].status'
```

`IdentityPlatformKeysInSync=False` with reason `PlatformKeysDiffer` names the shards that accept other keys, or that
publish none because they run without the gate. Such shards do not agree on which identities are valid.
A standalone virtual workspace server publishes nothing; give it the file of its shard.

To retire a platform key, sign its certifications and recoveries again with another key, then remove it from the
file. A recovery or certification signed by a key that is not in the file is refused.

### Certifying a legacy identity

Until it is certified, the anchor of a legacy identity is only what its holders publish. Someone who can write to the
cache server can add a holder with another anchor: the identity then stops for everyone with `IdentityAnchorConflict`.

In the workspace of a holder that has the legacy secret:

```sh
kubectl kcp identity certify apiexport widgets --platform-key platform.pem
```

The command reads the secret, checks that it gives the identity hash, derives the anchor from it and signs
`{identity hash, anchor}`. It refuses when the holder publishes another anchor than its secret gives.
With `--platform-keys-file` it also refuses a key that is not in that file.
`IdentityAnchorVerified` becomes true on every holder of the identity on every shard.

### Recovering an identity

A recovery replaces the anchor of an identity: chain and statements start again below another master key. The identity
hash stays. It is the repair for a fork, for a certification conflict and for a master key that got into the wrong
hands.

1. Ask the holder that is to own the identity for a new key, and wait for `status.identity.keyOffer`:

    ```sh
    kubectl annotate apiexport widgets identity.kcp.io/new-master-key=true
    ```

2. Sign the recovery to that key, and name the other holders that are to go on serving:

    ```sh
    kubectl kcp identity recover apiexport widgets --platform-key platform.pem --offered-key \
      --member root:org:other/widgets
    ```

`--master-key` and `--master-key-file` recover to a key that is kept outside of kcp instead.

- Recover to a key that never was a master key of the identity. Statements an older key signed before would count
  again below it. The command refuses a key the holder publishes as a former master key.
- Each recovery has a counter. The highest counter wins; an older recovery that is presented again changes nothing.
- Consumers move their pin to the recovery.
- Holders the recovery does not name, and that do not have the new key, stop serving.

### Metrics

| Metric | Labels | |
|---|---|---|
| `kcp_identity_statements_stored_total` | `shard`, `identity_hash` | A holder on the shard stored a new statement. Each holder of an identity counts once per statement. |
| `kcp_identity_transitions_stored_total` | `shard`, `identity_hash` | A holder stored a transition to another master key. |
| `kcp_identity_certifications_stored_total` | `shard`, `identity_hash` | A holder stored a certification. |
| `kcp_identity_recoveries_stored_total` | `shard`, `identity_hash` | A holder stored a recovery. |
| `kcp_identity_invalid_holders` | `shard`, `resource`, `reason` | Holders that may not serve their identity. |
| `kcp_identity_unverified_anchor_holders` | `shard`, `resource` | Holders of a legacy identity that is not certified. |

A statement or a transition nobody expected is the only sign kcp gives of a master key in the wrong hands.

The identity view of the [Admin workspace](../sharding/shards.md#the-admin-workspace-admin) lists, per identity, the
holders that are members by signature, and the conditions `Valid` and `AnchorVerified`.

## Limits

kcp does not check:

- **The location of an object.** A user cannot create an object in a foreign logical cluster, so a user cannot forge
  the location a statement names. A shard process that lies about it can.
- **The platform keys.** They are the root of certification and recovery.
- **Who holds the current master key.** Possession is control of the identity. Whoever can read the identity secret
  has the key. That includes an `APIExport` of someone else whose permission claim on `secrets` was accepted by an
  `APIBinding` in the workspace of the holder. Keep the master key [outside of kcp](#keep-the-master-key-outside-of-kcp)
  where that matters.
- **The spec of a holder.** Signatures cover who may serve an identity, not what an `APIExport` exports. Other shards
  read the schemas and permission claims of an `APIExport` from the cache server as it has them.
- **Propagation.** A revoked holder is served on a shard until the newer statement arrives there.
- **A legacy identity before its certification.**
- **Time.** Statements do not expire.

## Accepted risks

| Attacker has | Outcome | Repair |
|---|---|---|
| The current master key, or the secret of a legacy identity whose key was never replaced | Signs statements and a transition: takes the identity over | Recovery |
| The current master key | Signs a statement with the highest generation, 2^53 - 1; the owner cannot sign above it | Recovery |
| A superseded master key | Signs a second transition from it: fork, nobody serves the identity | Recovery |
| A platform key | Takes over any identity; certifies a wrong anchor for a legacy identity | None in kcp |
| Nothing; two holders of one secret both replace the master key | Fork | Recovery |
| Nothing; a shard cannot reach the cache server | A revoked holder is served on that shard until it can | Converges |
| A backup of a revoked holder, after every holder is gone | Accepted by a consumer without a pin; refused by pinned consumers | Keep one holder; recovery |
| Write access to the cache server, legacy identity not certified | A holder with another anchor: the identity stops, or a consumer without a pin accepts it | Certification |

## Reference

- Signatures are Ed25519 over SHA-256. Signed bytes are a fixed prefix per signed type, `kcp.io/identity/<type>\n`,
  followed by the JSON encoding of the content.
- The hash of a native identity is the SHA-256 of `kcp.io/identity/anchor\n` followed by the 32 bytes of the anchor.
  A legacy `key` that starts with this prefix is refused.
- The first master key of a legacy identity is derived from `key` with HKDF-SHA256, no salt, info
  `kcp.io/identity/legacy-master-key/v1`.
- Identity secret entries: `key` (legacy key), `master-key`, `next-master-key`.
- Limits: 32 named holders, 16 transitions per chain, generation and recovery counter up to 2^53 - 1.
- A user cannot write the status of an `APIExport`, an `APIBinding` or a `ClusterCachedResource`. The annotations
  `apis.v1alpha2.kcp.io/status-identity` and `apis.v1alpha2.kcp.io/status-identity-pins`, which carry status while an
  object is read as `v1alpha1`, can be written back unchanged only.
