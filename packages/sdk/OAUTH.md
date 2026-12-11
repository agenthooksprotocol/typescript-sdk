# OAuth 2.1 for Agent Hooks Protocol

`agenthooksprotocol/oauth` provides zero-dependency, MCP-aligned OAuth 2.1 client and resource-server primitives built on standard Web Fetch and Web Crypto APIs (RFC 9728, RFC 8414, OpenID Connect Discovery, RFC 7591, RFC 8707, PKCE S256, and Client ID Metadata Documents).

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

## Unattended flows: `ClientCredentialsProvider`

For server-to-server or CI harnesses, use `ClientCredentialsProvider`:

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
