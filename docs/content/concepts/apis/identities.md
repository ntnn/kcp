---
description: >
    How the identity of an APIExport or ClusterCachedResource keeps its hash while its keys rotate, is shared, handed
    over, revoked and recovered.
---

# Key event identities

!!! warning
    This feature is of alpha-version quality. To use it, enable the `KeyEventIdentities` feature gate on every shard
    **and** on every standalone `virtual-workspaces` server.

The [identity](./exporting-apis.md#apiexport-identity) of an `APIExport` or a
[`ClusterCachedResource`](./cached-resources.md#clustercachedresource-identity) decides where its instances are stored
and who may serve them. Without this feature the identity hash is the SHA-256 of a key in a secret: the hash names the
identity and proves the credential at once. The key can therefore never change, and whoever has a copy of the secret
has the identity for good.

With the feature gate the hash stays fixed and the keys behind it change:

- the keys rotate,
- several objects in different workspaces serve one identity, and one of them can be removed again,
- the authority over an identity moves to another workspace,
- a leaked secret is revoked,
- an identity whose keys are lost or stolen is recovered by the instance admin.

Every such change is a signed event. Each shard verifies the events itself. Nothing is believed because a status field
or a condition says so.

## The model

### Holders and members

An object that has an identity is a **holder**: an `APIExport` or a `ClusterCachedResource`.
The two kinds share one identity space: an identity may be held by objects of both kinds.

A holder that may serve the identity is a **member**.
The events of an identity name its members by **holder reference**: API group, resource, logical cluster name and
object name.
A user cannot create an object in a logical cluster they have no access to, so a reference cannot be forged by a user.

### The key event log

Every identity has a **log**: a chain of events, each naming the digest of the event before it.

| Event | Says | Authorised by |
|---|---|---|
| inception | first key, digests of the next keys, members | signature of the inception key |
| rotate | reveals one next key, digests of the keys after it, members | signature of the revealed key, whose digest the previous event committed to |
| recovery | replaces the event at its position and everything after it, digests of the next keys, members | a seal in the [platform log](#the-platform-log) |

A key signs exactly one event and is deleted afterwards.
The key for the next event exists before it is needed and only its digest is public (pre-rotation).

Every holder stores the whole log in `status.identity.log`, so the log survives while any holder of the identity exists.
The cache server replicates holders between shards. A shard that reads a log from there verifies it again.

Two different valid events at one position are a **fork**.
A forked identity is invalid on every shard, for every holder, until a recovery.
Both events are kept in `status.identity.fork` as evidence.

A log holds at most 128 events, an event names at most 16 members.

### Native and legacy identities

| | Native | Legacy |
|---|---|---|
| Created | with the feature gate on | before the feature gate, or from a secret with a `key` entry |
| Hash | digest of the inception event | SHA-256 of `key`, as without the feature |
| Tied to its log | by construction | by a [certification](#certify-a-legacy-identity) in the platform log |
| Secret entries | `identity-inception`, `identity-shared-member-key`, `identity-key.<digest>` | `key`, `identity-key.<digest>` |

The log of a legacy identity is derived from `key`, the same for everyone who has it.
Hashes do not change when the gate is enabled, and instances stay where they are.

Until it is certified a legacy identity works as before and every holder reports `IdentityLogVerified` false with
reason `LogUncertified`.

### Who is a member

1. Every holder the last event of the log names.
2. While the last event carries a shared member key: every holder whose secret has that key.
   This keeps [sharing by a copied secret](./exporting-apis.md#sharing-an-identity-with-another-apiexport) working,
   for native identities too, until the owner [revokes it](#revoke-a-shared-secret).

The first member the last event names has the **authority**: it is the holder that acts on its own spec.

### What a consumer pins

An `APIBinding` and a `ClusterCachedResourceEndpointSlice` remember the last event they accepted
(`status.boundResources[].identityPin`, `status.identityPin`).
They only follow a log that contains that event, or one a recovery sealed later replaced it with.
An older copy of a log is refused with reason `IdentityLogDoesNotExtendPin`.

A pin guarantees that a consumer is not moved back to an earlier state of an identity.
It does not cut a consumer off its own instances, and it is the only evidence left once every holder of an identity
is gone.

## Using it

The commands below use the `kubectl kcp identity` plugin. Everything it does for the owner of an identity is a change
of `spec.identity` or an annotation and can be done with `kubectl` as well.

### Look at an identity

```sh
kubectl kcp identity get my-export
kubectl kcp identity get my-resource --resource=clustercachedresources --platform-log-file=platform-log.json
```

The command verifies the log in the status itself and prints members, position and keys.
A log with a recovery event, or of a certified legacy identity, verifies only with the platform log.

On the holder:

| Condition | False with reason | Meaning |
|---|---|---|
| `IdentityValid` | `IdentityNotMember` | the log does not make this holder a member |
| | `IdentityForked` | two events at one position, see [recovery](#recover-an-identity) |
| | `IdentityLogInvalid` | the log does not verify |
| `IdentityLogVerified` | `LogUncertified` | legacy identity without a certification |
| `IdentityLogHasCapacity` | `LogFull` | 128 events; only a recovery continues the log |
| `IdentityKeyAvailable` | `IdentityKeyMissing` | a rotation is wanted and the secret lacks the key for it |

`status.identity.logStatus` is `Native`, `Certified` or `Unverified`.

The instance admin sees every identity as an `APIIdentity` in the
[Admin workspace](../sharding/shards.md#the-admin-workspace-admin), with a `Valid` condition and the same log status.

### Rotate

```sh
kubectl annotate apiexport my-export identity.kcp.io/rotate=<position of the last event>
```

The position of the last event is the length of `status.identity.log` minus one.
The holder rotates while the annotation names the last event, so one request rotates once.

A legacy identity should be rotated once after the gate is enabled, from **one** holder:

- the first next key is derived from `key`. Whoever has `key` can rotate first and name only themselves.
- two holders of one `key` that rotate at the same moment fork the identity by accident.

### Add and remove members

The new holder joins:

```yaml
apiVersion: apis.kcp.io/v1alpha2
kind: APIExport
metadata:
  name: my-export
spec:
  identity:
    hash: 5fdf7c7aaf407fd1594566869803f565bb84d22156cef5c445d2ee13ac2cfca6
```

It is no member yet and reports `IdentityNotMember`. The holder with the authority names it:

```yaml
spec:
  identity:
    members:
      - group: apis.kcp.io
        resource: apiexports
        cluster: 2xn3o1x9k4b7dq5h   # logical cluster name, not the workspace path
        name: my-export
```

A change of `members` rotates once. Removing an entry removes the member:
its bindings report `IdentityNotMember`, its virtual workspace stops serving, a `ClusterCachedResource` stops
replicating.

What is left behind by a removed member:

- instances in consumer workspaces stay and stay readable there,
- objects a `ClusterCachedResource` replicated stay in the cache server until it is deleted.

A removed member is served on a shard until the event that removes it has arrived there.

### Revoke a shared secret

```yaml
spec:
  identity:
    revokeSharedSecret: true
```

The next event carries no shared member key: a holder that only has a copy of the secret, and is not named in
`members`, is no member any more. This cannot be undone. Name the holders that should stay first.

### Move an identity to another workspace

1. The new holder joins and the old one names it, as above.
   The new holder names the old one in its own `members` if the old one should keep serving after the move.
2. The old holder hands over:

    ```sh
    kubectl kcp identity handover my-export --successor-workspace=root:org:new-home
    ```

    The command reads the key of the successor in the workspace of the successor and writes it to
    `spec.identity.successor`. It is never taken from a replicated copy.
3. The old holder writes one event that commits to the key of the successor and to a reserve key of its own.
4. The successor rotates on its own. From then on it has the authority and the reserve key is void.
5. Delete the old holder when it should stop serving. A finalizer keeps it until the successor has the handover event.

If the successor disappears before step 4, the old holder keeps the authority: set the rotate annotation on it.

Consumers bound to the old `APIExport` are not moved. `spec.reference` of an `APIBinding` is immutable.

### Keys in the secret

The controller keeps the keys of a holder in the secret the holder references:

- the key the last event committed to, for a holder with authority,
- one spare key, its digest in `status.identity.successorKeyDigest`.

Consequences:

- **A copy of the secret is the identity.** Whoever has it can rotate and name only themselves.
- A tool that owns the secret and removes entries it does not know removes keys. A key whose digest is published is
  never generated again.
- The owner may move a key out of the secret and put it back to rotate. Nothing rotates while it is missing.
- To replace the spare key, for example after the secret was exposed:

    ```sh
    kubectl annotate apiexport my-export identity.kcp.io/replace-successor-key=<status.identity.successorKeyDigest>
    ```

## For the instance admin

### The platform log

The platform has a log of its own. Its events carry **seals**: one authorises a recovery event of an identity, one
certifies a legacy identity. The platform key rotates with every event.

```sh
kubectl kcp identity platform init --platform-log-file=platform-log.json --platform-key-file=platform.key
```

- `platform-log.json` is public. Every shard and every standalone `virtual-workspaces` server gets a copy and is
  started with `--identity-platform-log-file=<path>`.
- `platform.key` signs the next event and is replaced by every command that seals. Keep it off the shards.
  **Whoever has it can take over every identity.**

A process applies what its copy of the file seals.
The file is read again every 5 seconds and may be created after the start.
A copy that is shorter than the log in use, or another log, is refused and the log in use stays.

Each shard publishes the head of its platform log in the status of its `Shard` object.
A shard with an older file is consistent, it just does not apply the newer seals yet.

| `IdentityPlatformLogConsistent` false with | Meaning |
|---|---|
| `PlatformLogDiverged` | another shard has a different event at one position |
| `PlatformLogForked` | the file itself holds two events at one position; nothing sealed from there on is applied |
| `PlatformLogFileRefused` | the file was replaced by something that is not a continuation |

### Recover an identity

For an identity that is forked, taken over, or whose keys are lost:

```sh
kubectl kcp identity recover my-export --workspace=:root:org:provider \
  --platform-log-file=platform-log.json --platform-key-file=platform.key
```

The command:

1. has the holder generate a new key, so that a copy of its secret is of no use afterwards,
2. writes a recovery event into `spec.identity.recovery` of the holder: it follows the last event the holder stores,
   names the holder and its `spec.identity.members`, and commits to the new key,
3. seals the event in the platform log.

Then copy the platform log to every shard and virtual workspace server. The recovery takes effect where the file is.

- The hash does not change. Consumers follow, their pin moves to the recovery.
- A holder that was a member only through a copy of the secret is no member afterwards.
- Check `spec.identity.members` of the holder first: the holder acts on its spec again right after the recovery.
- Between the seal reaching a shard and a holder there storing the event, the identity is invalid on that shard.

A holder that never was a member stores no log. Name an object that does:

```sh
kubectl kcp identity recover my-export --log-workspace=root:org:other ...
```

### Certify a legacy identity

```sh
kubectl kcp identity certify my-export --workspace=:root:org:provider \
  --platform-log-file=platform-log.json --platform-key-file=platform.key
```

The command reads the secret of the holder, checks that the hash is the hash of its `key`, derives the inception event
and seals it. Afterwards a log that starts with another inception event is refused for that hash, and the holders report
`IdentityLogVerified` true.

Before the certification, an attacker with write access to the cache server can put another log for the hash into a
replicated holder. One short write is enough to invalidate the identity until it is certified.

### Enabling and disabling

- Upgrade every shard and virtual workspace server first, then enable the gate everywhere.
- The standalone `virtual-workspaces` server needs `--feature-gates=KeyEventIdentities=true` and the platform log file
  too: it verifies identities itself.
- A shard with the gate off serves a legacy identity as before and does not touch its status.
  It does not serve a native identity.
- A legacy identity with one holder on a shard with the gate on and one on a shard with the gate off: the first has a
  log, so the second is no member on shards with the gate on.
- With the gate turned off again, native identities report `IdentityValid` false, the core `APIExports` included.

### Metrics

| Metric | Labels | |
|---|---|---|
| `kcp_identity_events_total` | `shard`, `resource` | events holders on this shard took into their status |
| `kcp_identity_recoveries_total` | `shard`, `resource` | recovery events among them |
| `kcp_identity_holder_invalid` | `shard`, `resource`, `reason` | holders that do not serve their identity |
| `kcp_identity_holder_unverified` | `shard`, `resource` | holders of an uncertified legacy identity |
| `kcp_identity_log_events`, `kcp_identity_log_event_limit` | `shard`, `identity`, `resource`, `cluster`, `name` | only for logs at or above 90% of the limit |

## Limits of the model

Assumed attacker: users, workspace admins, leaked secrets, stale or restored objects, a tampered record in the cache
server. A shard process that is itself malicious is out of scope.

Not checked:

- **Object location.** A shard that lies about the logical cluster of an object defeats holder references.
- **The platform log.** It is the root of every recovery and certification.
- **A next key in a secret.** Possession is authority. There is no detection besides metrics and pins.
- **Propagation.** There is no acknowledgement per shard.
- **A legacy identity before its certification.**
- **No second copy.** Nobody but the holders keeps a log. Keep one holder of every identity: once the last one is
  gone, a removed holder restored from a backup is accepted by every consumer without a pin, and without any copy of
  the log the identity cannot be recovered.

Accepted risks:

| Attacker has | Outcome | Way back |
|---|---|---|
| a secret with a next key | takeover by rotation | recovery |
| the platform key | takeover of any identity | none in kcp |
| a backup of a removed holder, after every holder is gone | accepted by consumers without a pin | keep one holder; recovery |
| a legacy `key` | member until the shared secret is revoked; takeover before the owner's first rotation; a fork after it, with write access below the API | rotate once, revoke; recovery |
| the reserve key of the old holder after a handover, or a used key that was not deleted, and write access below the API | fork | recovery |
| write access to the cache server, legacy identity not certified | identity invalid | certification |
| nothing; a shard with an older platform log file, or cut off from the cache server | recoveries not applied there; a removed holder served there | update the file; converges |
