---
description: >
  How kcp components route requests, resolve the logical cluster and forward to backends.
---

# Request Routing

The front-proxy, the shards, the cache server and the virtual workspaces server
all route requests the same way: by a table of declared routes, with the logical
cluster taken from a declared place in the path. This page describes the rules
they share and the mapping file that adds routes.

## Routes

Every component serves a fixed set of routes. A request that matches none of
them is answered with `403 Forbidden`, so the answer does not reveal which
paths exist. The same holds for a path that is not canonical, that is one with
empty, `.` or `..` elements.

| Component | Routes |
|---|---|
| Front-proxy | the paths of the [mapping file](#mapping-file), among them `/clusters/` for the logical clusters on the shards |
| Shard | `/clusters/{cluster}/...`, the health checks, `/metrics`, `/version` and everything below `/services/` |
| Cache server | `/shards/{shard}/clusters/{cluster}/...`, `/shards/{shard}/...`, the health checks and `/metrics`, each also below `/services/cache` |
| Virtual workspaces server | the path patterns of the virtual workspaces, among them those of its [mapping file](#mapping-file) |

A shard does not serve API paths without a logical cluster: `/api/v1/namespaces`
is `403`, `/clusters/root/api/v1/namespaces` is the request for the `root`
cluster. Clients running in a cluster with a service account token are the
exception; their requests are prefixed with the cluster named in the token.

## Logical Cluster

Where a route declares a cluster, the cluster is mandatory. The segment is one
of:

- `*`, a request across all logical clusters,
- a logical cluster name,
- a workspace path such as `root:org:team`.

Front-proxy and shards look workspace paths and cluster names up in their index
and continue with the cluster name. The cache server and the virtual workspaces
server have no index and accept `*` and names only.

A request is answered with the same `403 Forbidden` when the segment

- is missing or malformed,
- names a workspace or cluster that does not exist, or one the component may not
  serve: a logical cluster on another shard when asking a shard, `*` or a
  `system:` cluster when asking the front-proxy for `/clusters/`,
- is a workspace path where only names are accepted.

The body is the same in all cases, which keeps a caller from learning which
workspaces exist. A workspace that exists and is marked unavailable is answered
with `503`.

A shard lets a cluster name it does not know through to authentication, since
kcp itself creates a logical cluster by its name. Once the caller is known, only
kcp's own components may use such a name; everybody else gets the `403`.

## Forwarding

A component that forwards a request states two things about it: how the backend
learns who the caller is, and whether the caller's own credentials travel along.

| Identity | Meaning |
|---|---|
| Request header | the authenticated user is written into the identity headers (`X-Remote-User`, `X-Remote-Group`, `X-Remote-Extra-*` by default), which the backend trusts from the forwarder's client certificate |
| Impersonation | the forwarder authenticates as itself and impersonates the authenticated user |
| None | the forwarder passes no identity; the transport it was given carries one |

Independent of that:

- Identity headers a client sent are removed before any are written.
- The `Authorization` header and impersonation headers of the caller are removed,
  unless the backend is meant to evaluate them. Only the front-proxy passes them
  on, as shards authenticate tokens and evaluate impersonation themselves.
- The backend's certificate is verified.
- An anonymous caller is forwarded without identity headers. With impersonation
  a request without a user is refused.

| From | To | Identity | Caller credentials |
|---|---|---|---|
| Front-proxy | shard, mapped backend | request header | passed on |
| Shard | external virtual workspaces server | impersonation | removed |
| Shard | mount target | request header | removed |
| Shard | virtual workspace of a virtual resource | request header | removed |
| Virtual workspaces server | mapped backend | request header | removed |
| Initializing, terminating workspaces | shard | none, the transport impersonates | removed |
| Migrating workspaces | shard | impersonation | removed |

## Mapping File

A mapping file adds routes that are forwarded to a backend. The front-proxy
takes it with `--mapping-file`, the virtual workspaces server, embedded in a
shard or standalone, with `--virtual-workspaces-mapping-file`.

```yaml
- path: /clusters/
  backend: https://shard:6443
  backend_server_ca: /etc/kcp/tls/ca/tls.crt
  proxy_client_cert: /etc/kcp-front-proxy/requestheader-client/tls.crt
  proxy_client_key: /etc/kcp-front-proxy/requestheader-client/tls.key

- path: /services/organization/clusters/{cluster}
  backend: https://my-virtual-workspaces:6444
  backend_server_ca: /etc/kcp/tls/ca/tls.crt
  proxy_client_cert: /etc/kcp-front-proxy/requestheader-client/tls.crt
  proxy_client_key: /etc/kcp-front-proxy/requestheader-client/tls.key
```

| Field | Meaning |
|---|---|
| `path` | Path prefix. The requests for the path itself and everything below it are forwarded. |
| `backend` | URL of the backend. The request path is appended to its path. |
| `backend_server_ca` | CA bundle the backend's certificate is verified against. Required. |
| `proxy_client_cert`, `proxy_client_key` | Client certificate presented to the backend, which has to trust it for the identity headers. Required. |
| `user_header`, `group_header`, `extra_header_prefix` | Names of the identity headers. Default `X-Remote-User`, `X-Remote-Group`, `X-Remote-Extra-`. |

Rules for `path`:

- `{cluster}` declares where the logical cluster is. Only a mapping that
  declares it gets a cluster resolved, and with it the per-workspace
  authentication of the front-proxy. A `clusters` segment in the path a client
  sends has no meaning by itself.
- Other wildcards for one path element, such as `{name}`, are allowed and have
  no meaning. Wildcards spanning several elements are not.
- The more specific of two matching mappings wins. Mappings that conflict are
  refused at startup.

### Front-proxy

- `/clusters/` stands for the logical clusters on the shards. Its `backend` is
  not used: the request goes to the shard hosting the cluster. No other mapping
  may be below `/clusters/`.
- A mapping for `/` takes every request no other mapping matches. Without it
  such requests are `403`.

### Virtual Workspaces Server

- A mapping has to be below `/services/` and must not use the name of a built-in
  virtual workspace as its first element.
- The server authenticates the caller and names it to the backend, which has to
  authorize the request. Anonymous requests and requests asking to impersonate
  are not forwarded.
- `{cluster}` accepts `*` and logical cluster names. A workspace path is `403`,
  as the server has no index to resolve it.
