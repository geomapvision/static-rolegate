# static-rolegate

Role-based path authorization for static sites. Put a plain static file
server (for example [static-web-server](https://static-web-server.net/))
behind Traefik, let `oauth2-proxy` do the OIDC login, and static-rolegate
decides per request which path prefixes the user's roles may open, for
example a documentation site at `docs.example.com` where every role sees its
own sections. Default deny. It is a small, independent Go service and is not
affiliated with the projects it works with.

Chain: `oauth2-proxy` (OIDC login against Zitadel, session cookie) returns
the user's access token in `X-Auth-Request-Access-Token`; Traefik copies it
into the request (`authResponseHeaders`) and calls this service, which

1. verifies the JWT itself (Zitadel JWKS via OIDC discovery, issuer, expiry,
   audience, and authorized party), so a forged or injected header is useless
   even if it bypassed oauth2-proxy;
2. reads the role keys of the Zitadel roles claim. With `ZITADEL_PROJECT_ID`
   set, only `urn:zitadel:iam:org:project:<projectId>:roles` counts; without
   it, `urn:zitadel:iam:org:project:roles` is used;
3. applies the rules file: `required_role` for everything, `common` prefixes
   for all holders, per-role prefixes otherwise. Default deny.

Answers: 200 allow, 401 no or invalid token, 403 role or path denied.
`X-Forwarded-Uri` is decoded once and cleaned; a missing header, `..`
segments, NUL, backslashes, bad escapes, leftover `%` escapes and any path
outside the configured prefixes are denied.

## Configuration

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `OIDC_ISSUER` | yes | - | Issuer URL used for OIDC discovery, for example `https://id.example.com`. |
| `OIDC_AUDIENCE` | yes | - | OIDC client id. Tokens must be issued for it and `azp` must match when present. It must differ from `ZITADEL_PROJECT_ID`. |
| `ZITADEL_PROJECT_ID` | no | empty | Zitadel project id whose scoped roles claim is authoritative. When empty, the generic roles claim is used. |
| `RULES_FILE` | no | `/etc/static-rolegate/rules.yaml` | Path to the role-to-prefix rules file. |
| `LISTEN` | no | `:8080` | Address of the ForwardAuth listener. |
| `HEALTH_LISTEN` | no | `:8081` | Address of the health listener. Keep it in-cluster. |
| `OTEL_*` | no | - | Standard OpenTelemetry environment used by the autoexport exporters, for example `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_PROTOCOL`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_EXPORTER` and `OTEL_METRICS_EXPORTER`. Set `OTEL_TRACES_EXPORTER=none` and `OTEL_METRICS_EXPORTER=none` to disable export. |

Outbound OIDC discovery and JWKS requests use a 5 second timeout and are
traced as `static_rolegate.oidc_fetch` with the histogram
`static_rolegate.oidc_fetch.duration` (seconds). Attributes are `kind`
(`discovery`, `jwks` or `other`), `status` (HTTP status code or `error`) and
`outcome`.

## Rules format

`rules.yaml` is a starting example. Real sites mount their own file via
`RULES_FILE`.

```yaml
required_role: docs

common:
  - /
  - /guide/

roles:
  docs_admin:
    - /admin/
  docs_editor:
    - /editor/
  docs_client_example:
    - /clients/example/
```

* `required_role` must be set and must not be empty. Every user needs it,
  whatever their other roles.
* `common` is open to every user holding `required_role`.
* `roles` maps a role key to path prefixes. Role names must not be empty.
* All prefixes, in `common` and in `roles`, must be either exactly `/` or a
  clean path ending in `/`. They must start with `/`, equal
  `path.Clean(prefix) + "/"`, and must not contain `..`, `%`, `\`, NUL or
  `//`.
* A prefix ending in `/` covers that directory and the bare directory name,
  so `/admin/` covers `/admin/` and `/admin` but not `/admin-x/` or
  `/adminfoo.pdf`.
* `/` alone means only the landing page (`/` and `/index.html`), not the
  whole site.
* Unknown keys are an error. A typo such as `comon:` or `role:` stops the
  service at startup instead of silently changing access.

The load fails with an error that names the bad entry when any of these
rules is violated.

## Security model

The access token is verified locally: signature against the issuer's JWKS,
issuer, expiry, audience, and authorized party (`azp`). If `azp` is absent,
the audience must be exactly the client id, not just contain it. Only a
holder of `required_role` is considered, and access is granted only to the
normalised path prefixes of `common` or of roles the token actually carries.
Everything else is denied by default.

The service trusts the deployment boundary: Traefik and oauth2-proxy must
not pass through client-supplied authentication or forwarding headers, and
the listener must not be reachable from untrusted networks. It does not
trust the token header without verifying the JWT, and it does not read the
token from logs.

## Deployment notes

* Set `trustForwardHeader: false` on the Traefik ForwardAuth middlewares, so
  Traefik does not keep client-provided `X-Forwarded-*` values.
* Make sure the entrypoint does not trust client `X-Forwarded-*` headers.
  Configure `forwardedHeaders.trustedIPs` only for real proxies that sit in
  front of Traefik.
* A file server that follows symlinks must not contain links that cross a
  prefix boundary. A link inside `/guide/` that points into `/admin/` would
  let a user read content that the role rules deny by URL.
* Keep `HEALTH_LISTEN` on an internal interface or network policy.

## Build

    make test
    make image          # labelled owner=local, not pushed
    make push           # IMAGE, plus optional MIRRORS

The image defaults to `registry.example.com/static-rolegate`. Set `IMAGE`,
`OWNER`, `TAG` and `MIRRORS` as needed. The Containerfile pins both base
images by digest.
