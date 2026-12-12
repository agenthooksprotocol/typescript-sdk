import test from "node:test";
import assert from "node:assert/strict";
import {
  Hooks,
  ClientCredentialsProvider,
  PrivateKeyJwtProvider,
  JwtBearerProvider,
  TokenExchangeProvider,
  InMemoryOAuthClientProvider,
  UnauthorizedError,
} from "agenthooksprotocol/client";
import {
  auth,
  OAuthError,
  calculateCodeChallenge,
  discoverOAuthProtectedResourceMetadata,
  discoverAuthorizationServerMetadata,
  isPrivateHost,
  assertSafeUrl,
  parseWWWAuthenticate,
  extractResourceMetadataUrl,
  startAuthorization,
  getOAuthProtectedResourceMetadataUrl,
  protectedResourceMetadataHandler,
  requireBearerAuth,
  JWT_BEARER_CLIENT_ASSERTION_TYPE,
  JWT_BEARER_GRANT_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
  TOKEN_TYPE_ID_TOKEN,
  TOKEN_TYPE_JWT,
  TOKEN_TYPE_ID_JAG,
} from "agenthooksprotocol/oauth";

/**
 * In-memory mock OAuth 2.1 Authorization Server + Resource Server for testing
 * the full MCP-aligned OAuth flow without network flakiness.
 */
function createMockOAuthEnv(options = {}) {
  const {
    issuer = "https://auth.example.com",
    resource = "https://hooks.example.com/api/hooks",
    asMetadataPath = "/.well-known/oauth-authorization-server",
    prmPath = "/.well-known/oauth-protected-resource/api/hooks",
    supportsCIMD = false,
    supportsDCR = true,
    requiredScope = "hooks:write",
    stepUpScope = "hooks:admin",
    rotateRefreshToken = true,
  } = options;

  const issuerUrl = new URL(issuer);
  const issuerBase = issuer.replace(/\/$/, "");
  const requests = [];
  const registeredClients = new Map();
  const issuedCodes = new Map();
  const activeTokens = new Map();
  let tokenSeq = 0;

  const prmHandler = protectedResourceMetadataHandler({
    resource,
    authorization_servers: [issuer],
    scopes_supported: [requiredScope],
  });

  const resourceVerifier = {
    async verifyAccessToken(token) {
      const info = activeTokens.get(token);
      if (!info) throw new Error("Unknown token");
      return info;
    },
  };

  const fetchFn = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers);
    const bodyText = typeof init.body === "string" ? init.body : undefined;
    requests.push({ method, url: url.href, headers: Object.fromEntries(headers), body: bodyText });

    // 1. Protected Resource Metadata (RFC 9728)
    if (url.origin === new URL(resource).origin && url.pathname === prmPath) {
      return prmHandler(new Request(url, { method, headers }));
    }
    if (url.pathname.startsWith("/.well-known/oauth-protected-resource")) {
      return new Response(null, { status: 404 });
    }

    // 2. Authorization Server Metadata (RFC 8414 / OIDC)
    if (url.origin === issuerUrl.origin && url.pathname === asMetadataPath) {
      return Response.json({
        issuer,
        authorization_endpoint: `${issuerBase}/authorize`,
        token_endpoint: `${issuerBase}/token`,
        ...(supportsDCR ? { registration_endpoint: `${issuerBase}/register` } : {}),
        code_challenge_methods_supported: ["S256"],
        grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
        client_id_metadata_document_supported: supportsCIMD,
      });
    }
    if (url.pathname.includes("/.well-known/")) {
      return new Response(null, { status: 404 });
    }

    // 3. Dynamic Client Registration (RFC 7591)
    if (url.href === `${issuerBase}/register` && method === "POST") {
      if (!supportsDCR) {
        return Response.json({ error: "access_denied" }, { status: 403 });
      }
      const metadata = JSON.parse(bodyText ?? "{}");
      const client_id = `dcr-client-${registeredClients.size + 1}`;
      const record = { ...metadata, client_id, client_id_issued_at: Math.floor(Date.now() / 1000) };
      registeredClients.set(client_id, record);
      return Response.json(record, { status: 201 });
    }

    // 4. Token Endpoint
    if (url.href === `${issuerBase}/token` && method === "POST") {
      const params = new URLSearchParams(bodyText ?? "");
      const grantType = params.get("grant_type");
      const authHeader = headers.get("authorization");
      let clientId = params.get("client_id");
      if (!clientId && authHeader?.startsWith("Basic ")) {
        const decoded = atob(authHeader.slice(6));
        clientId = decodeURIComponent(decoded.split(":")[0]);
      }

      if (grantType === "authorization_code") {
        const code = params.get("code");
        const verifier = params.get("code_verifier");
        const record = issuedCodes.get(code);
        if (!record) {
          return Response.json({ error: "invalid_grant", error_description: "Unknown code" }, { status: 400 });
        }
        const expectedChallenge = await calculateCodeChallenge(verifier ?? "");
        if (expectedChallenge !== record.codeChallenge) {
          return Response.json({ error: "invalid_grant", error_description: "PKCE mismatch" }, { status: 400 });
        }
        issuedCodes.delete(code);
        const access_token = `at-${++tokenSeq}`;
        const refresh_token = `rt-${tokenSeq}`;
        const scopes = (record.scope ?? requiredScope).split(/\s+/).filter(Boolean);
        activeTokens.set(access_token, {
          token: access_token,
          clientId: clientId ?? record.clientId,
          scopes,
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          resource: new URL(params.get("resource") ?? resource),
        });
        return Response.json({
          access_token,
          token_type: "Bearer",
          expires_in: 3600,
          refresh_token,
          scope: scopes.join(" "),
        });
      }

      if (grantType === "refresh_token") {
        const rt = params.get("refresh_token");
        if (!rt || rt === "revoked-rt") {
          return Response.json({ error: "invalid_grant", error_description: "Refresh token invalid" }, { status: 400 });
        }
        const access_token = `at-${++tokenSeq}`;
        const requestedScope = params.get("scope");
        // Simulate AS refusing to grant stepUpScope via refresh alone (requires re-auth).
        const grantedScope = requestedScope && requestedScope.includes(stepUpScope)
          ? requiredScope
          : (requestedScope ?? requiredScope);
        const scopes = grantedScope.split(/\s+/).filter(Boolean);
        activeTokens.set(access_token, {
          token: access_token,
          clientId: clientId ?? "client",
          scopes,
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          resource: new URL(params.get("resource") ?? resource),
        });
        return Response.json({
          access_token,
          token_type: "Bearer",
          expires_in: 3600,
          ...(rotateRefreshToken ? { refresh_token: `rt-${tokenSeq}` } : {}),
          scope: grantedScope,
        });
      }

      if (grantType === "client_credentials") {
        const access_token = `cc-${++tokenSeq}`;
        const scopes = (params.get("scope") ?? requiredScope).split(/\s+/).filter(Boolean);
        activeTokens.set(access_token, {
          token: access_token,
          clientId: clientId ?? "cc-client",
          scopes,
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          resource: new URL(params.get("resource") ?? resource),
        });
        return Response.json({
          access_token,
          token_type: "Bearer",
          expires_in: 3600,
          scope: scopes.join(" "),
        });
      }

      return Response.json({ error: "unsupported_grant_type" }, { status: 400 });
    }

    // 5. Protected AHP Resource Endpoint
    if (url.href === resource && method === "POST") {
      const rpc = JSON.parse(bodyText ?? "{}");
      const needAdmin = rpc?.params?.event?.tool?.name === "admin_tool";
      const guard = requireBearerAuth({
        verifier: resourceVerifier,
        requiredScopes: needAdmin ? [requiredScope, stepUpScope] : [requiredScope],
        resourceMetadataUrl: `${url.origin}${prmPath}`,
        expectedResource: resource,
      });
      const authResult = await guard(new Request(url, { method, headers }));
      if (authResult instanceof Response) return authResult;
      return Response.json({
        jsonrpc: "2.0",
        id: rpc.id,
        result: { protocolVersion: "draft", effects: [] },
      });
    }

    return new Response(null, { status: 404 });
  };

  function approveAuthorization(authorizationUrl) {
    const code = `code-${issuedCodes.size + 1}`;
    issuedCodes.set(code, {
      clientId: authorizationUrl.searchParams.get("client_id"),
      codeChallenge: authorizationUrl.searchParams.get("code_challenge"),
      redirectUri: authorizationUrl.searchParams.get("redirect_uri"),
      scope: authorizationUrl.searchParams.get("scope"),
      resource: authorizationUrl.searchParams.get("resource"),
    });
    return code;
  }

  return {
    issuer,
    resource,
    fetchFn,
    requests,
    registeredClients,
    activeTokens,
    approveAuthorization,
  };
}

test("full client OAuth flow: 401 -> PRM -> AS metadata -> PKCE S256 -> callback -> request -> refresh -> 403 step-up", async () => {
  const env = createMockOAuthEnv();
  const redirects = [];
  const provider = new InMemoryOAuthClientProvider({
    redirectUrl: "http://127.0.0.1:8765/callback",
    clientMetadata: {
      client_name: "AHP Test Client",
      redirect_uris: ["http://127.0.0.1:8765/callback"],
    },
    onRedirect(url) {
      redirects.push(url);
    },
  });

  // 1. Unauthenticated request receives 401 with WWW-Authenticate resource_metadata
  const firstResponse = await env.fetchFn(env.resource, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: "1", method: "hooks/intercept", params: {} }),
  });
  assert.equal(firstResponse.status, 401);
  const resourceMetadataUrl = extractResourceMetadataUrl(firstResponse);
  assert.equal(
    resourceMetadataUrl?.href,
    "https://hooks.example.com/.well-known/oauth-protected-resource/api/hooks",
  );

  // 2. auth() discovers PRM -> AS metadata -> DCR -> PKCE S256 -> REDIRECT
  const step1 = await auth(provider, {
    serverUrl: env.resource,
    resourceMetadataUrl,
    fetchFn: env.fetchFn,
  });
  assert.equal(step1, "REDIRECT");
  assert.equal(redirects.length, 1);
  const authUrl = redirects[0];
  assert.equal(authUrl.origin, "https://auth.example.com");
  assert.equal(authUrl.pathname, "/authorize");
  assert.equal(authUrl.searchParams.get("response_type"), "code");
  assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
  assert.equal(
    authUrl.searchParams.get("code_challenge"),
    await calculateCodeChallenge(provider.codeVerifier()),
  );
  assert.equal(authUrl.searchParams.get("resource"), env.resource);
  assert.equal(authUrl.searchParams.get("scope"), "hooks:write");
  assert.ok(authUrl.searchParams.get("state"));

  // 3. Complete authorization callback -> AUTHORIZED
  const code = env.approveAuthorization(authUrl);
  const step2 = await auth(provider, {
    serverUrl: env.resource,
    authorizationCode: code,
    resourceMetadataUrl,
    fetchFn: env.fetchFn,
  });
  assert.equal(step2, "AUTHORIZED");
  const initialTokens = provider.tokens();
  assert.ok(initialTokens?.access_token);
  assert.ok(initialTokens?.refresh_token);

  // 4. Authenticated Hooks dispatch succeeds with saved token
  const hooks = new Hooks(
    {
      protocolVersion: "draft",
      hooks: [
        {
          id: "oauth.backend",
          transport: { type: "http", url: env.resource },
          subscriptions: [
            {
              mode: "intercept",
              events: ["tool.before"],
              timeoutMs: 5000,
              failurePolicy: "fail-closed",
              content: { default: "metadata" },
            },
          ],
        },
      ],
    },
    {
      source: "urn:test:oauth",
      harness: { name: "test", version: "1" },
      capabilities: { toolBefore: { intercept: { deny: true } } },
      authProvider: provider,
      fetch: env.fetchFn,
    },
  );
  try {
    const normal = await hooks.toolBefore({
      callId: "c1",
      name: "read",
      path: "native",
      origin: "native",
      input: {},
    });
    assert.deepEqual(normal.diagnostics, []);

    // 5. Token invalidation triggers automatic refresh on 401 and replays request
    env.activeTokens.delete(initialTokens.access_token);
    const afterRefresh = await hooks.toolBefore({
      callId: "c2",
      name: "read",
      path: "native",
      origin: "native",
      input: {},
    });
    assert.deepEqual(afterRefresh.diagnostics, []);
    assert.notEqual(provider.tokens().access_token, initialTokens.access_token);

    // 6. 403 insufficient_scope triggers step-up re-authorization (REDIRECT because refresh couldn't widen scope)
    const stepUpAttempt = await hooks.toolBefore({
      callId: "c3",
      name: "admin_tool",
      path: "native",
      origin: "native",
      input: {},
    });
    assert.equal(stepUpAttempt.diagnostics.length, 1);
    assert.equal(redirects.length, 2);
    const stepUpUrl = redirects[1];
    assert.equal(stepUpUrl.searchParams.get("scope"), "hooks:write hooks:admin");

    // 7. Complete step-up authorization and retry succeeds
    const stepUpCode = env.approveAuthorization(stepUpUrl);
    const step3 = await auth(provider, {
      serverUrl: env.resource,
      authorizationCode: stepUpCode,
      fetchFn: env.fetchFn,
    });
    assert.equal(step3, "AUTHORIZED");

    const afterStepUp = await hooks.toolBefore({
      callId: "c4",
      name: "admin_tool",
      path: "native",
      origin: "native",
      input: {},
    });
    assert.deepEqual(afterStepUp.diagnostics, []);
  } finally {
    await hooks.close();
  }
});

test("PRM discovery falls back from path well-known to root well-known, and AS discovery falls back to OIDC", async () => {
  const seen = [];
  const fetchFn = async (url) => {
    const u = new URL(String(url));
    seen.push(u.href);
    // PRM only exists at origin root, not path-specific
    if (u.href === "https://api.example.com/.well-known/oauth-protected-resource") {
      return Response.json({
        resource: "https://api.example.com/v1/hooks",
        authorization_servers: ["https://idp.example.com/tenant"],
      });
    }
    // AS metadata only exists at OIDC path suffix fallback
    if (u.href === "https://idp.example.com/tenant/.well-known/openid-configuration") {
      return Response.json({
        issuer: "https://idp.example.com/tenant",
        authorization_endpoint: "https://idp.example.com/tenant/authorize",
        token_endpoint: "https://idp.example.com/tenant/token",
      });
    }
    return new Response(null, { status: 404 });
  };

  const prm = await discoverOAuthProtectedResourceMetadata(
    "https://api.example.com/v1/hooks",
    undefined,
    fetchFn,
  );
  assert.equal(prm.resource, "https://api.example.com/v1/hooks");
  assert.deepEqual(seen.slice(0, 2), [
    "https://api.example.com/.well-known/oauth-protected-resource/v1/hooks",
    "https://api.example.com/.well-known/oauth-protected-resource",
  ]);

  const asMeta = await discoverAuthorizationServerMetadata(
    "https://idp.example.com/tenant",
    undefined,
    fetchFn,
  );
  assert.equal(asMeta?.token_endpoint, "https://idp.example.com/tenant/token");
  assert.deepEqual(seen.slice(2), [
    "https://idp.example.com/.well-known/oauth-authorization-server/tenant",
    "https://idp.example.com/.well-known/openid-configuration/tenant",
    "https://idp.example.com/tenant/.well-known/openid-configuration",
  ]);
});

test("client selection order: pre-registered > CIMD > DCR", async () => {
  // 1. Pre-registered wins even when CIMD & DCR are both available
  {
    const env = createMockOAuthEnv({ supportsCIMD: true, supportsDCR: true });
    const provider = new InMemoryOAuthClientProvider({
      redirectUrl: "http://127.0.0.1:8000/cb",
      clientMetadata: { redirect_uris: ["http://127.0.0.1:8000/cb"] },
      clientMetadataUrl: "https://client.example.com/oauth/client.json",
      clientInformation: { client_id: "preregistered-id" },
    });
    const res = await auth(provider, { serverUrl: env.resource, fetchFn: env.fetchFn });
    assert.equal(res, "REDIRECT");
    assert.equal(provider.lastAuthorizationUrl?.searchParams.get("client_id"), "preregistered-id");
    assert.equal(env.registeredClients.size, 0);
  }

  // 2. CIMD wins over DCR when clientInformation() is undefined and AS advertises support
  {
    const env = createMockOAuthEnv({ supportsCIMD: true, supportsDCR: true });
    const cimdUrl = "https://client.example.com/oauth/client.json";
    const provider = new InMemoryOAuthClientProvider({
      redirectUrl: "http://127.0.0.1:8000/cb",
      clientMetadata: { redirect_uris: ["http://127.0.0.1:8000/cb"] },
      clientMetadataUrl: cimdUrl,
    });
    const res = await auth(provider, { serverUrl: env.resource, fetchFn: env.fetchFn });
    assert.equal(res, "REDIRECT");
    assert.equal(provider.lastAuthorizationUrl?.searchParams.get("client_id"), cimdUrl);
    assert.equal(env.registeredClients.size, 0);
  }

  // 2b. Invalid CIMD URL (non-HTTPS or root path) is rejected
  for (const badUrl of ["http://client.example.com/client.json", "https://client.example.com/"]) {
    const env = createMockOAuthEnv({ supportsCIMD: true, supportsDCR: true });
    const provider = new InMemoryOAuthClientProvider({
      redirectUrl: "http://127.0.0.1:8000/cb",
      clientMetadata: { redirect_uris: ["http://127.0.0.1:8000/cb"] },
      clientMetadataUrl: badUrl,
    });
    await assert.rejects(
      auth(provider, { serverUrl: env.resource, fetchFn: env.fetchFn }),
      (err) => err instanceof OAuthError && err.errorCode === "invalid_client_metadata",
    );
  }

  // 3. DCR fallback when AS does not support CIMD
  {
    const env = createMockOAuthEnv({ supportsCIMD: false, supportsDCR: true });
    const provider = new InMemoryOAuthClientProvider({
      redirectUrl: "http://127.0.0.1:8000/cb",
      clientMetadata: { client_name: "DCR Client", redirect_uris: ["http://127.0.0.1:8000/cb"] },
      clientMetadataUrl: "https://client.example.com/oauth/client.json",
    });
    const res = await auth(provider, { serverUrl: env.resource, fetchFn: env.fetchFn });
    assert.equal(res, "REDIRECT");
    assert.equal(env.registeredClients.size, 1);
    assert.equal(provider.clientInformation()?.client_id, "dcr-client-1");
    assert.equal(provider.lastAuthorizationUrl?.searchParams.get("client_id"), "dcr-client-1");
  }
});

test("startAuthorization accepts 127.0.0.1, [::1], localhost, and HTTPS redirects; rejects non-loopback HTTP and dangerous schemes", async () => {
  const metadata = {
    issuer: "https://auth.example.com",
    authorization_endpoint: "https://auth.example.com/authorize",
    token_endpoint: "https://auth.example.com/token",
    code_challenge_methods_supported: ["S256"],
  };
  const clientInformation = { client_id: "c1" };

  for (const redirectUrl of [
    "http://127.0.0.1:8080/callback",
    "http://[::1]:8080/callback",
    "http://localhost:8080/callback",
    "https://app.example.com/callback",
  ]) {
    const { authorizationUrl, codeVerifier } = await startAuthorization(metadata.issuer, {
      metadata,
      clientInformation,
      redirectUrl,
    });
    assert.equal(authorizationUrl.searchParams.get("redirect_uri"), new URL(redirectUrl).href);
    assert.ok(codeVerifier.length >= 43);
  }

  for (const badRedirect of [
    "http://example.com/callback",
    "javascript:alert(1)",
    "data:text/html,hi",
  ]) {
    await assert.rejects(
      startAuthorization(metadata.issuer, {
        metadata,
        clientInformation,
        redirectUrl: badRedirect,
      }),
    );
  }
});

test("ClientCredentialsProvider authenticates unattended Hooks requests end-to-end", async () => {
  const env = createMockOAuthEnv();
  const provider = new ClientCredentialsProvider({
    clientId: "svc-client",
    clientSecret: "svc-secret",
    scope: "hooks:write",
    additionalParams: { audience: "ahp" },
  });

  assert.throws(
    () => provider.redirectToAuthorization(),
    (err) => err instanceof OAuthError && err.errorCode === "unsupported_grant_type",
  );

  const hooks = new Hooks(
    {
      protocolVersion: "draft",
      hooks: [
        {
          id: "cc.backend",
          transport: { type: "http", url: env.resource },
          subscriptions: [
            {
              mode: "intercept",
              events: ["tool.before"],
              timeoutMs: 5000,
              failurePolicy: "fail-closed",
              content: { default: "metadata" },
            },
          ],
        },
      ],
    },
    {
      source: "urn:test:cc",
      harness: { name: "test", version: "1" },
      capabilities: { toolBefore: { intercept: { deny: true } } },
      authProvider: provider,
      fetch: env.fetchFn,
    },
  );
  try {
    const result = await hooks.toolBefore({
      callId: "cc-1",
      name: "read",
      path: "native",
      origin: "native",
      input: {},
    });
    assert.deepEqual(result.diagnostics, []);
    assert.ok(provider.tokens()?.access_token.startsWith("cc-"));

    const tokenCall = env.requests.find((r) => r.url.endsWith("/token"));
    assert.ok(tokenCall);
    assert.ok(tokenCall.headers.authorization?.startsWith("Basic "));
    const bodyParams = new URLSearchParams(tokenCall.body);
    assert.equal(bodyParams.get("grant_type"), "client_credentials");
    assert.equal(bodyParams.get("audience"), "ahp");
    assert.equal(bodyParams.get("resource"), env.resource);
  } finally {
    await hooks.close();
  }
});

test("structural compatibility: plain MCP-shaped OAuthClientProvider works directly with auth() and Hooks", async () => {
  const env = createMockOAuthEnv();
  let savedClient;
  let savedTokens;
  let savedVerifier;
  let lastRedirect;

  // Plain object matching @modelcontextprotocol/sdk/client/auth.js OAuthClientProvider
  // with zero AHP-specific properties or imports.
  const mcpProvider = {
    redirectUrl: "http://localhost:3333/oauth/callback",
    clientMetadata: {
      client_name: "Plain MCP Client",
      redirect_uris: ["http://localhost:3333/oauth/callback"],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
    clientInformation() {
      return savedClient;
    },
    saveClientInformation(info) {
      savedClient = info;
    },
    tokens() {
      return savedTokens;
    },
    saveTokens(tokens) {
      savedTokens = tokens;
    },
    redirectToAuthorization(url) {
      lastRedirect = url;
    },
    saveCodeVerifier(verifier) {
      savedVerifier = verifier;
    },
    codeVerifier() {
      return savedVerifier;
    },
  };

  assert.equal(
    await auth(mcpProvider, { serverUrl: env.resource, fetchFn: env.fetchFn }),
    "REDIRECT",
  );
  assert.ok(lastRedirect instanceof URL);
  assert.ok(savedClient?.client_id);

  const code = env.approveAuthorization(lastRedirect);
  assert.equal(
    await auth(mcpProvider, {
      serverUrl: env.resource,
      authorizationCode: code,
      fetchFn: env.fetchFn,
    }),
    "AUTHORIZED",
  );
  assert.ok(savedTokens?.access_token);

  const hooks = new Hooks(
    {
      protocolVersion: "draft",
      hooks: [
        {
          id: "mcp.compat",
          transport: { type: "http", url: env.resource },
          subscriptions: [
            {
              mode: "intercept",
              events: ["tool.before"],
              timeoutMs: 5000,
              failurePolicy: "fail-closed",
              content: { default: "metadata" },
            },
          ],
        },
      ],
    },
    {
      source: "urn:test:mcp-compat",
      harness: { name: "test", version: "1" },
      capabilities: { toolBefore: { intercept: { deny: true } } },
      authProvider: mcpProvider,
      fetch: env.fetchFn,
    },
  );
  try {
    const res = await hooks.toolBefore({
      callId: "mcp-1",
      name: "read",
      path: "native",
      origin: "native",
      input: {},
    });
    assert.deepEqual(res.diagnostics, []);
  } finally {
    await hooks.close();
  }
});

test("server-side protectedResourceMetadataHandler and requireBearerAuth", async () => {
  // 1. PRM URL computation
  assert.equal(
    getOAuthProtectedResourceMetadataUrl("https://hooks.example.com/"),
    "https://hooks.example.com/.well-known/oauth-protected-resource",
  );
  assert.equal(
    getOAuthProtectedResourceMetadataUrl("https://hooks.example.com/v1/hooks"),
    "https://hooks.example.com/.well-known/oauth-protected-resource/v1/hooks",
  );

  // 2. protectedResourceMetadataHandler (GET, OPTIONS CORS, POST 405)
  const metadata = {
    resource: "https://hooks.example.com/v1/hooks",
    authorization_servers: ["https://auth.example.com"],
    scopes_supported: ["hooks:read", "hooks:write"],
  };
  const prm = protectedResourceMetadataHandler(metadata);

  const optionsRes = prm(new Request("https://hooks.example.com/.well-known/oauth-protected-resource/v1/hooks", { method: "OPTIONS" }));
  assert.equal(optionsRes.status, 204);
  assert.equal(optionsRes.headers.get("access-control-allow-origin"), "*");
  assert.match(optionsRes.headers.get("access-control-allow-methods") ?? "", /GET/);

  const getRes = prm(new Request("https://hooks.example.com/.well-known/oauth-protected-resource/v1/hooks"));
  assert.equal(getRes.status, 200);
  assert.equal(getRes.headers.get("access-control-allow-origin"), "*");
  assert.deepEqual(await getRes.json(), metadata);

  const postRes = prm(new Request("https://hooks.example.com/.well-known/oauth-protected-resource/v1/hooks", { method: "POST" }));
  assert.equal(postRes.status, 405);

  // 3. requireBearerAuth verification cases
  const now = Math.floor(Date.now() / 1000);
  const tokens = {
    valid: {
      token: "valid",
      clientId: "c1",
      scopes: ["hooks:read", "hooks:write"],
      expiresAt: now + 300,
      resource: new URL("https://hooks.example.com/v1/hooks"),
    },
    expired: {
      token: "expired",
      clientId: "c1",
      scopes: ["hooks:read", "hooks:write"],
      expiresAt: now - 10,
      resource: new URL("https://hooks.example.com/v1/hooks"),
    },
    wrongResource: {
      token: "wrongResource",
      clientId: "c1",
      scopes: ["hooks:read", "hooks:write"],
      expiresAt: now + 300,
      resource: new URL("https://other.example.com/hooks"),
    },
    lowScope: {
      token: "lowScope",
      clientId: "c1",
      scopes: ["hooks:read"],
      expiresAt: now + 300,
      resource: new URL("https://hooks.example.com/v1/hooks"),
    },
  };

  const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl("https://hooks.example.com/v1/hooks");
  const guarded = requireBearerAuth(
    {
      verifier: {
        async verifyAccessToken(token) {
          if (!(token in tokens)) throw new Error("Token rejected");
          return tokens[token];
        },
      },
      requiredScopes: ["hooks:read", "hooks:write"],
      resourceMetadataUrl,
      expectedResource: "https://hooks.example.com/v1/hooks",
    },
    (_req, authInfo) => Response.json({ ok: true, clientId: authInfo.clientId }),
  );

  // Missing Authorization -> 401 with resource_metadata
  const missingRes = await guarded(new Request("https://hooks.example.com/v1/hooks", { method: "POST" }));
  assert.equal(missingRes.status, 401);
  const missingChallenge = parseWWWAuthenticate(missingRes.headers.get("www-authenticate"));
  assert.equal(missingChallenge?.resourceMetadata, resourceMetadataUrl);

  // Unknown token -> 401
  const unknownRes = await guarded(
    new Request("https://hooks.example.com/v1/hooks", {
      method: "POST",
      headers: { Authorization: "Bearer nope" },
    }),
  );
  assert.equal(unknownRes.status, 401);

  // Expired token -> 401
  const expiredRes = await guarded(
    new Request("https://hooks.example.com/v1/hooks", {
      method: "POST",
      headers: { Authorization: "Bearer expired" },
    }),
  );
  assert.equal(expiredRes.status, 401);

  // Wrong resource -> 401
  const wrongResourceRes = await guarded(
    new Request("https://hooks.example.com/v1/hooks", {
      method: "POST",
      headers: { Authorization: "Bearer wrongResource" },
    }),
  );
  assert.equal(wrongResourceRes.status, 401);

  // Missing scope -> 403 with insufficient_scope + scope + resource_metadata
  const lowScopeRes = await guarded(
    new Request("https://hooks.example.com/v1/hooks", {
      method: "POST",
      headers: { Authorization: "Bearer lowScope" },
    }),
  );
  assert.equal(lowScopeRes.status, 403);
  const scopeChallenge = parseWWWAuthenticate(lowScopeRes.headers.get("www-authenticate"));
  assert.equal(scopeChallenge?.error, "insufficient_scope");
  assert.equal(scopeChallenge?.scope, "hooks:read hooks:write");
  assert.equal(scopeChallenge?.resourceMetadata, resourceMetadataUrl);

  // Valid token -> 200
  const okRes = await guarded(
    new Request("https://hooks.example.com/v1/hooks", {
      method: "POST",
      headers: { Authorization: "Bearer valid" },
    }),
  );
  assert.equal(okRes.status, 200);
  assert.deepEqual(await okRes.json(), { ok: true, clientId: "c1" });

  // Verify UnauthorizedError export
  assert.equal(new UnauthorizedError().name, "UnauthorizedError");
});

function fromBase64Url(input) {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

function toPkcs8Pem(pkcs8Buffer) {
  const base64 = btoa(String.fromCharCode(...new Uint8Array(pkcs8Buffer)));
  const lines = base64.match(/.{1,64}/g)?.join("\n") ?? base64;
  return `-----BEGIN PRIVATE KEY-----\n${lines}\n-----END PRIVATE KEY-----`;
}

function decodeJwt(jwt) {
  const parts = jwt.split(".");
  assert.equal(parts.length, 3, "JWT must have 3 dot-separated segments");
  const header = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[0])));
  const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[1])));
  const signature = fromBase64Url(parts[2]);
  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  return { header, payload, signature, signingInput };
}

test("PrivateKeyJwtProvider signs and verifies RS256 (PKCS#8 PEM) and ES256 (JWK) client assertions", async () => {
  // 1. RS256 via PKCS#8 PEM + auth() end-to-end
  const rsaKeyPair = await globalThis.crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const rsaPem = toPkcs8Pem(await globalThis.crypto.subtle.exportKey("pkcs8", rsaKeyPair.privateKey));

  const rs256Provider = new PrivateKeyJwtProvider({
    clientId: "rsa-client-1",
    privateKey: rsaPem,
    algorithm: "RS256",
    keyId: "rsa-kid-1",
    scope: "hooks:write",
    additionalClaims: { org: "acme" },
    additionalParams: { tenant: "prod" },
  });

  // Also test direct 3-arg `{ tokenEndpoint }` context call
  const directHeaders = new Headers();
  const directParams = new URLSearchParams();
  await rs256Provider.addClientAuthentication(directHeaders, directParams, {
    tokenEndpoint: "https://auth.example.com/token",
  });
  assert.equal(directParams.get("client_assertion_type"), JWT_BEARER_CLIENT_ASSERTION_TYPE);
  const directDecoded = decodeJwt(directParams.get("client_assertion"));
  assert.equal(directDecoded.header.alg, "RS256");
  assert.equal(directDecoded.header.kid, "rsa-kid-1");
  assert.equal(directDecoded.payload.iss, "rsa-client-1");
  assert.equal(directDecoded.payload.sub, "rsa-client-1");
  assert.equal(directDecoded.payload.aud, "https://auth.example.com/token");
  assert.equal(directDecoded.payload.org, "acme");
  assert.ok(directDecoded.payload.jti);
  assert.ok(directDecoded.payload.exp > directDecoded.payload.iat);
  const rsaDirectValid = await globalThis.crypto.subtle.verify(
    { name: "RSASSA-PKCS1-v1_5" },
    rsaKeyPair.publicKey,
    directDecoded.signature,
    directDecoded.signingInput,
  );
  assert.equal(rsaDirectValid, true, "RS256 JWT signature must verify with public key");

  // Full auth() flow with RS256
  const env = createMockOAuthEnv();
  const rs256Result = await auth(rs256Provider, {
    serverUrl: env.resource,
    fetchFn: env.fetchFn,
  });
  assert.equal(rs256Result, "AUTHORIZED");
  assert.ok(rs256Provider.tokens()?.access_token);
  const tokenReq = env.requests.find((r) => r.url === "https://auth.example.com/token");
  assert.ok(tokenReq);
  const tokenReqParams = new URLSearchParams(tokenReq.body);
  assert.equal(tokenReqParams.get("grant_type"), "client_credentials");
  assert.equal(tokenReqParams.get("client_assertion_type"), JWT_BEARER_CLIENT_ASSERTION_TYPE);
  assert.equal(tokenReqParams.get("tenant"), "prod");
  const authDecoded = decodeJwt(tokenReqParams.get("client_assertion"));
  assert.equal(authDecoded.payload.aud, "https://auth.example.com/token");
  const rsaAuthValid = await globalThis.crypto.subtle.verify(
    { name: "RSASSA-PKCS1-v1_5" },
    rsaKeyPair.publicKey,
    authDecoded.signature,
    authDecoded.signingInput,
  );
  assert.equal(rsaAuthValid, true, "RS256 assertion from auth() must verify");

  // 2. ES256 via JWK + custom tokenEndpointAudience + Hooks integration
  const ecKeyPair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const ecJwk = await globalThis.crypto.subtle.exportKey("jwk", ecKeyPair.privateKey);
  const es256Provider = new PrivateKeyJwtProvider({
    clientId: "ec-client-1",
    privateKey: ecJwk,
    algorithm: "ES256",
    keyId: "ec-kid-1",
    tokenEndpointAudience: "https://auth.example.com",
    scope: "hooks:write",
  });

  const ecEnv = createMockOAuthEnv();
  const hooks = new Hooks(
    {
      protocolVersion: "draft",
      hooks: [
        {
          id: "pkjwt.backend",
          transport: { type: "http", url: ecEnv.resource },
          subscriptions: [
            {
              mode: "intercept",
              events: ["tool.before"],
              timeoutMs: 5000,
              failurePolicy: "fail-closed",
              content: { default: "metadata" },
            },
          ],
        },
      ],
    },
    {
      source: "urn:test:pkjwt",
      harness: { name: "test", version: "1" },
      capabilities: { toolBefore: { intercept: { deny: true } } },
      authProvider: es256Provider,
      fetch: ecEnv.fetchFn,
    },
  );
  try {
    const res = await hooks.toolBefore({
      callId: "pkjwt-1",
      name: "read",
      path: "native",
      origin: "native",
      input: {},
    });
    assert.deepEqual(res.diagnostics, []);
  } finally {
    await hooks.close();
  }

  const ecTokenReq = ecEnv.requests.find((r) => r.url === "https://auth.example.com/token");
  assert.ok(ecTokenReq);
  const ecParams = new URLSearchParams(ecTokenReq.body);
  assert.equal(ecParams.get("client_assertion_type"), JWT_BEARER_CLIENT_ASSERTION_TYPE);
  const ecDecoded = decodeJwt(ecParams.get("client_assertion"));
  assert.equal(ecDecoded.header.alg, "ES256");
  assert.equal(ecDecoded.header.kid, "ec-kid-1");
  assert.equal(ecDecoded.payload.iss, "ec-client-1");
  assert.equal(ecDecoded.payload.aud, "https://auth.example.com");
  const ecValid = await globalThis.crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    ecKeyPair.publicKey,
    ecDecoded.signature,
    ecDecoded.signingInput,
  );
  assert.equal(ecValid, true, "ES256 JWT signature must verify with public key");
});

test("JwtBearerProvider supports clientless RFC 7523 workload identity with discovery and explicit tokenEndpoint", async () => {
  const receivedTokenReqs = [];
  const issuer = "https://auth.example.com";
  const resource = "https://hooks.example.com/api/hooks";

  const fetchFn = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const headers = new Headers(init.headers);
    const body = typeof init.body === "string" ? init.body : "";

    if (url.pathname === "/.well-known/oauth-protected-resource/api/hooks") {
      return Response.json({
        resource,
        authorization_servers: [issuer],
        scopes_supported: ["hooks:write"],
      });
    }
    if (url.pathname === "/.well-known/oauth-authorization-server") {
      return Response.json({
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        grant_types_supported: [JWT_BEARER_GRANT_TYPE],
      });
    }
    if (url.href === `${issuer}/token` || url.href === "https://idp.example.com/oauth2/token") {
      const params = new URLSearchParams(body);
      receivedTokenReqs.push({ url: url.href, headers: Object.fromEntries(headers), params });
      assert.equal(params.get("grant_type"), JWT_BEARER_GRANT_TYPE);
      return Response.json({
        access_token: `jwt-bearer-at-${receivedTokenReqs.length}`,
        token_type: "Bearer",
        expires_in: 600,
        scope: params.get("scope") ?? "hooks:write",
      });
    }
    if (url.href === resource) {
      if (headers.get("authorization") !== "Bearer jwt-bearer-at-1") {
        return new Response(null, {
          status: 401,
          headers: {
            "WWW-Authenticate": `Bearer resource_metadata="https://hooks.example.com/.well-known/oauth-protected-resource/api/hooks"`,
          },
        });
      }
      const rpc = JSON.parse(body);
      return Response.json({ jsonrpc: "2.0", id: rpc.id, result: { protocolVersion: "draft", effects: [] } });
    }
    return new Response(null, { status: 404 });
  };

  // 1. Clientless discovery flow via Hooks({ authProvider })
  const workloadProvider = new JwtBearerProvider({
    assertion: async () => "eyJhbGciOiJFUzI1NiJ9.workload-assertion.sig",
    scope: "hooks:write",
  });
  const hooks = new Hooks(
    {
      protocolVersion: "draft",
      hooks: [
        {
          id: "workload.backend",
          transport: { type: "http", url: resource },
          subscriptions: [
            {
              mode: "intercept",
              events: ["tool.before"],
              timeoutMs: 5000,
              failurePolicy: "fail-closed",
              content: { default: "metadata" },
            },
          ],
        },
      ],
    },
    {
      source: "urn:test:workload",
      harness: { name: "test", version: "1" },
      capabilities: { toolBefore: { intercept: { deny: true } } },
      authProvider: workloadProvider,
      fetch: fetchFn,
    },
  );
  try {
    const res = await hooks.toolBefore({
      callId: "wl-1",
      name: "read",
      path: "native",
      origin: "native",
      input: {},
    });
    assert.deepEqual(res.diagnostics, []);
  } finally {
    await hooks.close();
  }

  assert.equal(receivedTokenReqs.length, 1);
  assert.equal(receivedTokenReqs[0].url, `${issuer}/token`);
  assert.equal(receivedTokenReqs[0].params.get("assertion"), "eyJhbGciOiJFUzI1NiJ9.workload-assertion.sig");
  assert.equal(receivedTokenReqs[0].params.get("resource"), resource);
  assert.equal(receivedTokenReqs[0].params.get("client_id"), null);
  assert.equal(receivedTokenReqs[0].headers.authorization, undefined);

  // 2. Explicit tokenEndpoint + client auth
  const explicitProvider = new JwtBearerProvider({
    assertion: "static-assertion-jwt",
    tokenEndpoint: "https://idp.example.com/oauth2/token",
    resource: "https://api.example.com/hooks",
    clientId: "wl-client",
    clientSecret: "wl-secret",
  });
  const res2 = await auth(explicitProvider, { serverUrl: resource, fetchFn });
  assert.equal(res2, "AUTHORIZED");
  assert.equal(receivedTokenReqs.length, 2);
  assert.equal(receivedTokenReqs[1].url, "https://idp.example.com/oauth2/token");
  assert.equal(receivedTokenReqs[1].params.get("resource"), "https://api.example.com/hooks");
  assert.ok(receivedTokenReqs[1].headers.authorization?.startsWith("Basic "));
});

test("TokenExchangeProvider supports RFC 8693 token exchange and Enterprise-Managed Authorization (ID-JAG)", async () => {
  const exchangeReqs = [];
  const bearerReqs = [];
  const resource = "https://hooks.example.com/api/hooks";

  const fetchFn = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const body = typeof init.body === "string" ? init.body : "";
    const params = new URLSearchParams(body);

    if (url.href === "https://idp.corp.example.com/oauth2/token") {
      exchangeReqs.push(params);
      assert.equal(params.get("grant_type"), TOKEN_EXCHANGE_GRANT_TYPE);
      return Response.json({
        access_token: "id-jag-jwt-token",
        issued_token_type: TOKEN_TYPE_ID_JAG,
        token_type: "N_A",
        expires_in: 300,
      });
    }
    if (url.pathname === "/.well-known/oauth-protected-resource/api/hooks") {
      return Response.json({
        resource,
        authorization_servers: ["https://as.hooks.example.com"],
        scopes_supported: ["hooks:write"],
      });
    }
    if (url.href === "https://as.hooks.example.com/.well-known/oauth-authorization-server") {
      return Response.json({
        issuer: "https://as.hooks.example.com",
        authorization_endpoint: "https://as.hooks.example.com/authorize",
        token_endpoint: "https://as.hooks.example.com/token",
        grant_types_supported: [JWT_BEARER_GRANT_TYPE],
      });
    }
    if (url.href === "https://as.hooks.example.com/token") {
      bearerReqs.push(params);
      assert.equal(params.get("grant_type"), JWT_BEARER_GRANT_TYPE);
      assert.equal(params.get("assertion"), "id-jag-jwt-token");
      return Response.json({
        access_token: "ema-resource-access-token",
        token_type: "Bearer",
        expires_in: 3600,
        scope: "hooks:write",
      });
    }
    return new Response(null, { status: 404 });
  };

  // Step 1: Exchange enterprise OIDC ID token for an ID-JAG via RFC 8693
  const idJagProvider = new TokenExchangeProvider({
    subjectToken: async () => "oidc-id-token-123",
    subjectTokenType: TOKEN_TYPE_ID_TOKEN,
    actorToken: async () => "agent-actor-jwt",
    actorTokenType: TOKEN_TYPE_JWT,
    requestedTokenType: TOKEN_TYPE_ID_JAG,
    audience: "https://as.hooks.example.com",
    resource,
    scope: "hooks:write",
    tokenEndpoint: "https://idp.corp.example.com/oauth2/token",
  });

  const step1 = await auth(idJagProvider, { serverUrl: resource, fetchFn });
  assert.equal(step1, "AUTHORIZED");
  assert.equal(idJagProvider.tokens()?.access_token, "id-jag-jwt-token");
  assert.equal(exchangeReqs.length, 1);
  assert.equal(exchangeReqs[0].get("subject_token"), "oidc-id-token-123");
  assert.equal(exchangeReqs[0].get("subject_token_type"), TOKEN_TYPE_ID_TOKEN);
  assert.equal(exchangeReqs[0].get("actor_token"), "agent-actor-jwt");
  assert.equal(exchangeReqs[0].get("actor_token_type"), TOKEN_TYPE_JWT);
  assert.equal(exchangeReqs[0].get("requested_token_type"), TOKEN_TYPE_ID_JAG);
  assert.equal(exchangeReqs[0].get("audience"), "https://as.hooks.example.com");
  assert.equal(exchangeReqs[0].get("resource"), resource);

  // Step 2: Present the ID-JAG via RFC 7523 JwtBearerProvider at the resource AS
  const emaResourceProvider = new JwtBearerProvider({
    assertion: () => idJagProvider.tokens().access_token,
    scope: "hooks:write",
  });
  const step2 = await auth(emaResourceProvider, { serverUrl: resource, fetchFn });
  assert.equal(step2, "AUTHORIZED");
  assert.equal(emaResourceProvider.tokens()?.access_token, "ema-resource-access-token");
  assert.equal(bearerReqs.length, 1);
});

test("SSRF guard rejects private, loopback, metadata, and non-HTTPS endpoints by default and allows with allowPrivateAddresses", async () => {
  // Unit checks for isPrivateHost / assertSafeUrl
  for (const host of [
    "169.254.169.254",
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "0.0.0.0",
    "localhost",
    "api.localhost",
    "metadata.google.internal",
    "[::1]",
    "[fc00::1]",
    "[fd12:3456::1]",
    "[fe80::1]",
    "[::ffff:127.0.0.1]",
    "[::ffff:169.254.169.254]",
  ]) {
    assert.equal(isPrivateHost(host), true, `Expected ${host} to be private`);
    assert.throws(
      () => assertSafeUrl(`https://${host}/token`),
      OAuthError,
      `Expected https://${host}/token to be rejected`,
    );
  }
  assert.equal(isPrivateHost("auth.example.com"), false);
  assert.equal(assertSafeUrl("https://auth.example.com/token").href, "https://auth.example.com/token");
  assert.throws(() => assertSafeUrl("http://auth.example.com/token"), OAuthError);
  assert.equal(
    assertSafeUrl("http://127.0.0.1:8080/token", { allowPrivateAddresses: true }).href,
    "http://127.0.0.1:8080/token",
  );

  const ccProvider = new ClientCredentialsProvider({
    clientId: "ssrf-client",
    clientSecret: "ssrf-secret",
  });

  // 1. Malicious WWW-Authenticate resource_metadata pointing to AWS IMDS 169.254.169.254
  const fetchedUrls1 = [];
  await assert.rejects(
    auth(ccProvider, {
      serverUrl: "https://hooks.example.com/api/hooks",
      resourceMetadataUrl: "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
      fetchFn: async (input) => {
        fetchedUrls1.push(String(input));
        return new Response("leaked", { status: 200 });
      },
    }),
    OAuthError,
  );
  assert.deepEqual(fetchedUrls1, [], "Must block before issuing fetch to 169.254.169.254");

  // 2. Malicious PRM pointing authorization_servers to RFC 1918 10.0.0.1
  const fetchedUrls2 = [];
  await assert.rejects(
    auth(ccProvider, {
      serverUrl: "https://hooks.example.com/api/hooks",
      fetchFn: async (input) => {
        const href = String(input);
        fetchedUrls2.push(href);
        if (href.includes("oauth-protected-resource")) {
          return Response.json({
            resource: "https://hooks.example.com/api/hooks",
            authorization_servers: ["https://10.0.0.1"],
          });
        }
        return new Response("internal", { status: 200 });
      },
    }),
    OAuthError,
  );
  assert.equal(
    fetchedUrls2.some((u) => u.includes("10.0.0.1")),
    false,
    "Must block before issuing fetch to 10.0.0.1",
  );

  // 3. Malicious AS metadata pointing token_endpoint to 127.0.0.1
  const fetchedUrls3 = [];
  await assert.rejects(
    auth(ccProvider, {
      serverUrl: "https://hooks.example.com/api/hooks",
      fetchFn: async (input) => {
        const href = String(input);
        fetchedUrls3.push(href);
        if (href.includes("oauth-protected-resource")) {
          return Response.json({
            resource: "https://hooks.example.com/api/hooks",
            authorization_servers: ["https://auth.example.com"],
          });
        }
        if (href.includes("oauth-authorization-server")) {
          return Response.json({
            issuer: "https://auth.example.com",
            authorization_endpoint: "https://auth.example.com/authorize",
            token_endpoint: "http://127.0.0.1:8080/token",
          });
        }
        return new Response("local", { status: 200 });
      },
    }),
    OAuthError,
  );
  assert.equal(
    fetchedUrls3.some((u) => u.includes("127.0.0.1")),
    false,
    "Must block before issuing fetch to 127.0.0.1",
  );

  // 4. Local development server allowed when allowPrivateAddresses: true
  const localEnv = createMockOAuthEnv({
    issuer: "http://127.0.0.1:9999",
    resource: "http://127.0.0.1:9998/api/hooks",
  });
  const localResult = await auth(ccProvider, {
    serverUrl: localEnv.resource,
    fetchFn: localEnv.fetchFn,
    allowPrivateAddresses: true,
  });
  assert.equal(localResult, "AUTHORIZED");
  assert.ok(ccProvider.tokens()?.access_token);
});
