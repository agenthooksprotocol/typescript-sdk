# OAuth 2.1 for Agent Hooks Protocol

`agenthooksprotocol/oauth` provides zero-dependency, MCP-aligned OAuth 2.1 client and resource-server primitives built on standard Web Fetch and Web Crypto APIs (RFC 9728, RFC 8414, OpenID Connect Discovery, RFC 7591, RFC 8707, RFC 7523, RFC 8693, PKCE S256, and Client ID Metadata Documents).

The client `OAuthClientProvider` interface is structurally compatible with `@modelcontextprotocol/sdk/client/auth.js`: any existing MCP `OAuthClientProvider` implementation can be passed directly to `auth()` or `Hooks` with zero adapter.

## Client: `OAuthClientProvider` and `auth()`

```ts
import { auth, InMemoryOAuthClientProvider } from "agenthooksprotocol/oauth";

const provider = new InMemoryOAuthClientProvider({
  redirectUrl: "http://127.0.0.1:8765/callback",
  clientMetadata: {
    client_name: "My Agent Harness",
    redirect_uris: ["http://127.0.0.1:8765/callback"],
  },
  async onRedirect(authorizationUrl) {
    // Open browser or prompt the user with authorizationUrl.href
  },
});

const result = await auth(provider, { serverUrl: "https://hooks.example.com/api/hooks" });
if (result === "REDIRECT") {
  // Wait for the OAuth callback to receive `code`, then finish the exchange:
  const completed = await auth(provider, {
    serverUrl: "https://hooks.example.com/api/hooks",
    authorizationCode: code,
  });
  // completed === "AUTHORIZED"; tokens are saved via provider.saveTokens()
}
```

### Discovery, registration, and PKCE flow

`auth(provider, options)` performs the full MCP 2025-11-25 OAuth 2.1 sequence:

1. **Protected Resource Metadata (RFC 9728)**: Fetches `resourceMetadataUrl` (from `WWW-Authenticate: Bearer resource_metadata="..."`) if provided, otherwise tries `/.well-known/oauth-protected-resource<path>` then `/.well-known/oauth-protected-resource`.
2. **Authorization Server Metadata (RFC 8414 / OIDC)**: Tries RFC 8414 well-known metadata first, then falls back to OpenID Connect Discovery 1.0 endpoints.
3. **Client identification** (in priority order):
   - Pre-registered client returned by `provider.clientInformation()`.
   - **Client ID Metadata Document (CIMD)** via `provider.clientMetadataUrl` (HTTPS with non-root path) when the AS advertises `client_id_metadata_document_supported: true`.
   - **Dynamic Client Registration (RFC 7591)** via `registerClient()` when the AS exposes `registration_endpoint`, saving the result through `provider.saveClientInformation()`.
4. **Token acquisition**:
   - Exchanges `authorizationCode` with the stored PKCE `codeVerifier()` and RFC 8707 `resource`.
   - Refreshes an existing `refresh_token` if present (and falls through to re-authorization if a stepped-up `scope` is not covered).
   - Runs `provider.prepareTokenRequest()` for non-interactive grants such as `client_credentials`.
   - Otherwise generates a PKCE S256 challenge, calls `provider.saveCodeVerifier()` and `provider.redirectToAuthorization()`, and returns `"REDIRECT"`. HTTP loopback redirects allow `127.0.0.1`, `[::1]`, and `localhost`.

Pass `serverUrl` as a string when audience spelling matters. `auth()` uses it as the RFC 8707 resource, excluding the fragment, even when discovery returns a different resource. A `URL` object may already have normalized the port or trailing slash.

For browser callbacks, `discoverAuthorizationServerMetadata()` exposes `authorization_response_iss_parameter_supported`. If true, require `iss` and compare it with the selected issuer before exchanging the code. The host owns callback validation. Only browser authorization checks advertised S256 support.

### Handle token failures

Token endpoint HTTP errors throw `TokenEndpointError`, a subclass of `OAuthError`. Inspect `status`, `oauthError` (if supplied), `refresh`, and `retryable`. `retryAfter` preserves the server's seconds or HTTP date. Error bodies and descriptions are omitted. HTTP 408, 429, 5xx, and unknown or missing OAuth codes are retryable. `auth()` propagates transient refresh failures without clearing tokens; explicit terminal rejections can trigger reauthorization.

### Share a refresh across requests

Use `startRefresh` from `agenthooksprotocol/oauth` instead of automatic refresh when the host leases a grant and controls publication. Keep one task per lease in the session. Pass the issuer, resource and client ID recorded with the lease so the SDK can reject mismatches before exchange. For example, with a host store that checks the lease version, cancellation and deadline atomically at commit:

```ts
const deadline = Date.now() + 10_000;
const task = startRefresh(issuer, {
  metadata, clientInformation, resource, deadline,
  grant: {
    issuer: lease.issuer, resource: lease.resource,
    clientId: lease.clientId, refreshToken: lease.refreshToken,
  },
  publish: (tokens, signal) =>
    store.replaceIfCurrent(lease.version, tokens, signal, deadline), // Promise<boolean>
});
await task.wait(requestSignal);
const current = await store.load();
```

Canceling a waiter leaves the exchange running. `wait()` returns no credentials. Return `false` from `publish` if logout or a newer login superseded the lease. Call `task.shutdown()` on session close. Shutdown or expiry aborts the task signal and releases waiters, but cannot undo a rotation or force custom store code to stop. If the new token was lost, sign in again.

## Unattended and workload identity flows

### `ClientCredentialsProvider`

For server-to-server or CI harnesses using shared client secrets:

```ts
import { ClientCredentialsProvider } from "agenthooksprotocol/oauth";

const provider = new ClientCredentialsProvider({
  clientId: process.env.AHP_CLIENT_ID!,
  clientSecret: process.env.AHP_CLIENT_SECRET!,
  scope: "hooks:write",
  // Optional: "client_secret_basic" (default) or "client_secret_post"
  tokenEndpointAuthMethod: "client_secret_basic",
});
```

### `PrivateKeyJwtProvider` (RFC 7523 `private_key_jwt`)

For asymmetric client authentication without shared secrets (RS256, RS384, RS512, ES256, ES384 via Web Crypto, accepting PKCS#8 PEM, JWK, or `CryptoKey`):

```ts
import { PrivateKeyJwtProvider } from "agenthooksprotocol/oauth";

const provider = new PrivateKeyJwtProvider({
  clientId: "my-client",
  privateKey: process.env.AHP_PRIVATE_KEY_PEM!,
  algorithm: "ES256",
  keyId: "key-2026-01",
  scope: "hooks:write",
});
```

### `JwtBearerProvider` (RFC 7523) and `TokenExchangeProvider` (RFC 8693 / ID-JAG)

For clientless workload identity and Enterprise-Managed Authorization (EMA):

```ts
import {
  JwtBearerProvider,
  TokenExchangeProvider,
  TOKEN_TYPE_ID_TOKEN,
  TOKEN_TYPE_ID_JAG,
} from "agenthooksprotocol/oauth";

// Exchange an enterprise ID token for an ID-JAG (RFC 8693):
const idJagProvider = new TokenExchangeProvider({
  subjectToken: () => getEnterpriseIdToken(),
  subjectTokenType: TOKEN_TYPE_ID_TOKEN,
  requestedTokenType: TOKEN_TYPE_ID_JAG,
  audience: "https://as.hooks.example.com",
  resource: "https://hooks.example.com/api/hooks",
  tokenEndpoint: "https://idp.corp.example.com/oauth2/token",
});

// Present a workload JWT or ID-JAG to the resource's authorization server (RFC 7523):
const workloadProvider = new JwtBearerProvider({
  assertion: () => getWorkloadJwt(),
  scope: "hooks:write",
});
```

Both providers implement `OAuthClientProvider` and plug directly into `auth()` and `Hooks({ authProvider })`.

## SSRF protection (`allowPrivateAddresses`)

By default, discovery (`discoverOAuthProtectedResourceMetadata`, `discoverAuthorizationServerMetadata`), registration (`registerClient`), and token requests (`exchangeAuthorization`, `refreshAuthorization`, `fetchToken`, `auth`) enforce `assertSafeUrl()`: they require `https:` and reject loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata addresses (`169.254.169.254`, `fe80::/10`, `metadata.google.internal`), and IPv6 ULA (`fc00::/7`).

For local development against `http://127.0.0.1` or `http://localhost`, explicitly opt in with `allowPrivateAddresses: true` on `auth()` / discovery options or `Hooks({ auth: { allowPrivateAddresses: true } })`.

## Integrating with `Hooks`

Pass any `OAuthClientProvider` (or a per-endpoint resolver function `(context) => OAuthClientProvider | undefined`) as `authProvider` on `HooksOptions`:

```ts
import { Hooks, ClientCredentialsProvider } from "agenthooksprotocol/client";

const hooks = new Hooks(registration, {
  source: "urn:example:harness",
  harness: { name: "my-harness", version: "1.0.0" },
  capabilities: { toolBefore: { intercept: { deny: true } } },
  authProvider: new ClientCredentialsProvider({
    clientId: "my-client",
    clientSecret: process.env.AHP_CLIENT_SECRET!,
  }),
});
```

On HTTP deliveries:
- If `provider.tokens()` returns an `access_token`, `Hooks` sends `Authorization: Bearer <access_token>`.
- On `401 Unauthorized` or `403 Forbidden` with `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."`, `Hooks` invokes `auth()` with the response's `resource_metadata` URL and requested `scope`.
- If `auth()` returns `"AUTHORIZED"`, replayable requests (`hooks/intercept`, `hooks/configuration`) are replayed once with the new token; notifications and uploads are never replayed.
- If `auth()` returns `"REDIRECT"`, `Hooks` throws `UnauthorizedError` so the host can complete interactive authorization.

## Resource server: `protectedResourceMetadataHandler` and `requireBearerAuth`

Exported from both `agenthooksprotocol/server` and `agenthooksprotocol/oauth`, these Web Fetch helpers implement RFC 9728 metadata serving and RFC 6750 Bearer token verification:

```ts
import {
  hooks,
  getOAuthProtectedResourceMetadataUrl,
  protectedResourceMetadataHandler,
  requireBearerAuth,
} from "agenthooksprotocol/server";

const resourceUrl = "https://hooks.example.com/api/hooks";
const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(resourceUrl);

const serveMetadata = protectedResourceMetadataHandler({
  resource: resourceUrl,
  authorization_servers: ["https://auth.example.com"],
  scopes_supported: ["hooks:write"],
});

const handleHooks = requireBearerAuth(
  {
    verifier: {
      async verifyAccessToken(token) {
        // Verify JWT or introspect token and return AuthInfo
        return verifyJwt(token);
      },
    },
    requiredScopes: ["hooks:write"],
    resourceMetadataUrl,
    expectedResource: resourceUrl,
  },
  (req, _authInfo) => hooks.handle(req, handlers),
);
```

- `protectedResourceMetadataHandler(metadata)` handles `GET` (200 JSON) and `OPTIONS` (204 CORS preflight) with permissive `Access-Control-Allow-Origin: *` headers.
- `requireBearerAuth(options, handler?)` validates `Authorization: Bearer <token>`, token expiry (`expiresAt`), RFC 8707 audience (`expectedResource`), and `requiredScopes`, returning `401` with `resource_metadata` or `403` with `error="insufficient_scope"` and `scope` on failure.
