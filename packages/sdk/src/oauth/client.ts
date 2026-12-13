/**
 * Core MCP-aligned OAuth 2.1 client functions:
 * - `auth()` full orchestrator (PRM -> AS discovery -> CIMD/DCR -> PKCE/refresh/client_credentials)
 * - `registerClient()` (RFC 7591 Dynamic Client Registration)
 * - `startAuthorization()` (PKCE S256 + RFC 8707 `resource` + loopback redirects)
 * - `exchangeAuthorization()` (authorization_code token exchange)
 * - `refreshAuthorization()` (refresh_token exchange)
 */

import {
  assertSafeUrl,
  discoverAuthorizationServerMetadata,
  discoverOAuthProtectedResourceMetadata,
} from "./discovery.js";
import { generatePKCEChallenge } from "./pkce.js";
import {
  OAuthError,
  TokenEndpointError,
  type AuthResult,
  type FetchLike,
  type OAuthClientInformation,
  type OAuthClientInformationFull,
  type OAuthClientMetadata,
  type OAuthClientProvider,
  type OAuthMetadata,
  type OAuthProtectedResourceMetadata,
  type OAuthTokens,
} from "./types.js";

const DANGEROUS_SCHEMES = new Set(["javascript:", "data:", "vbscript:"]);
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

function validateRedirectUrl(redirectUrl: string | URL): URL {
  const parsed =
    typeof redirectUrl === "string" ? new URL(redirectUrl) : redirectUrl;
  if (DANGEROUS_SCHEMES.has(parsed.protocol)) {
    throw new Error(`Unsafe redirect URL scheme: ${parsed.protocol}`);
  }
  if (parsed.protocol === "http:") {
    const host = parsed.hostname.toLowerCase();
    if (!LOOPBACK_HOSTS.has(host)) {
      throw new Error(
        `HTTP redirect URL must use a loopback host (localhost, 127.0.0.1, or [::1]), got ${parsed.hostname}`,
      );
    }
  }
  return parsed;
}

// Preserve the literal RFC 8707 audience, including default ports and root paths.
export function resourceIdentifier(value: string | URL): string {
  const resource = String(value).split("#", 1)[0]!;
  if (!resource || /[\x00-\x20\x7f]/.test(resource)) {
    throw new OAuthError("invalid_target", "Invalid resource identifier");
  }
  return resource;
}

function isValidClientMetadataUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" && parsed.pathname !== "/" && parsed.pathname.length > 1;
  } catch {
    return false;
  }
}

async function parseErrorResponse(response: Response): Promise<OAuthError> {
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return new OAuthError(
      "server_error",
      `OAuth request failed with HTTP ${response.status}`,
    );
  }
  if (body && typeof body === "object" && !Array.isArray(body)) {
    const record = body as Record<string, unknown>;
    if (typeof record.error === "string") {
      return new OAuthError(
        record.error,
        typeof record.error_description === "string"
          ? record.error_description
          : undefined,
        typeof record.error_uri === "string" ? record.error_uri : undefined,
      );
    }
  }
  return new OAuthError(
    "server_error",
    `OAuth request failed with HTTP ${response.status}`,
  );
}

async function requestTokens(
  fetchFn: FetchLike,
  endpoint: URL,
  headers: Headers,
  params: URLSearchParams,
  signal?: AbortSignal,
): Promise<OAuthTokens> {
  signal?.throwIfAborted();
  const response = await fetchFn(endpoint, {
    method: "POST",
    headers,
    body: params.toString(),
    ...(signal && { signal }),
  });
  const body: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const code = body && typeof body === "object" && "error" in body
      ? body.error : undefined;
    throw new TokenEndpointError(
      response.status,
      response.headers.get("Retry-After") ?? undefined,
      typeof code === "string" ? code : undefined,
      params.get("grant_type") === "refresh_token",
    );
  }
  return parseTokens(body);
}

function parseTokens(data: unknown): OAuthTokens {
  if (
    !data ||
    typeof data !== "object" ||
    Array.isArray(data) ||
    typeof (data as Record<string, unknown>).access_token !== "string" ||
    !(data as Record<string, unknown>).access_token ||
    typeof (data as Record<string, unknown>).token_type !== "string"
  ) {
    throw new OAuthError(
      "invalid_response",
      "Token response missing required access_token or token_type",
    );
  }
  return data as OAuthTokens;
}

async function applyClientAuthentication(
  headers: Headers,
  params: URLSearchParams,
  tokenEndpoint: URL,
  clientInformation: OAuthClientInformation | undefined,
  metadata?: OAuthMetadata,
  addClientAuthentication?: OAuthClientProvider["addClientAuthentication"],
): Promise<void> {
  if (addClientAuthentication) {
    await addClientAuthentication(headers, params, tokenEndpoint, metadata);
    return;
  }

  if (!clientInformation) {
    return;
  }

  const supported = metadata?.token_endpoint_auth_methods_supported;
  if (clientInformation.client_secret) {
    const useBasic =
      !supported || supported.includes("client_secret_basic");
    if (useBasic) {
      const credentials = `${encodeURIComponent(clientInformation.client_id)}:${encodeURIComponent(clientInformation.client_secret)}`;
      headers.set("Authorization", `Basic ${btoa(credentials)}`);
    } else {
      params.set("client_id", clientInformation.client_id);
      params.set("client_secret", clientInformation.client_secret);
    }
  } else {
    params.set("client_id", clientInformation.client_id);
  }
}

export interface RegisterClientOptions {
  metadata?: OAuthMetadata | undefined;
  clientMetadata: OAuthClientMetadata;
  fetchFn?: FetchLike | undefined;
  /** Allow HTTP and private/loopback/link-local addresses (default: `false`). */
  allowPrivateAddresses?: boolean | undefined;
}

/**
 * Dynamically register an OAuth client (RFC 7591).
 */
export async function registerClient(
  issuerUrl: string | URL,
  {
    metadata,
    clientMetadata,
    fetchFn = fetch,
    allowPrivateAddresses,
  }: RegisterClientOptions,
): Promise<OAuthClientInformationFull> {
  const endpoint = assertSafeUrl(
    metadata?.registration_endpoint
      ? new URL(metadata.registration_endpoint)
      : new URL("/register", issuerUrl),
    { allowPrivateAddresses },
  );

  const payload: Record<string, unknown> = { ...clientMetadata };
  if (clientMetadata.redirect_uris) {
    payload.redirect_uris = clientMetadata.redirect_uris.map((u) => String(u));
  }

  const response = await fetchFn(endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw await parseErrorResponse(response);
  }

  const data: unknown = await response.json();
  if (
    !data ||
    typeof data !== "object" ||
    Array.isArray(data) ||
    typeof (data as Record<string, unknown>).client_id !== "string" ||
    !(data as Record<string, unknown>).client_id
  ) {
    throw new OAuthError(
      "invalid_client_metadata",
      "Dynamic client registration response missing client_id",
    );
  }
  return data as OAuthClientInformationFull;
}

export interface StartAuthorizationOptions {
  metadata?: OAuthMetadata | undefined;
  clientInformation: OAuthClientInformation;
  redirectUrl: string | URL;
  scope?: string | undefined;
  state?: string | undefined;
  resource?: string | URL | undefined;
}

/**
 * Prepare an OAuth 2.1 Authorization Code + PKCE S256 authorization URL.
 * Validates PKCE S256 support when advertised and allows `localhost`, `127.0.0.1`,
 * and `[::1]` loopback redirect URIs per MCP 2025-11-25.
 */
export async function startAuthorization(
  issuerUrl: string | URL,
  {
    metadata,
    clientInformation,
    redirectUrl,
    scope,
    state,
    resource,
  }: StartAuthorizationOptions,
): Promise<{ authorizationUrl: URL; codeVerifier: string }> {
  const validatedRedirect = validateRedirectUrl(redirectUrl);

  if (
    metadata?.code_challenge_methods_supported !== undefined &&
    (!Array.isArray(metadata.code_challenge_methods_supported) ||
      !metadata.code_challenge_methods_supported.includes("S256"))
  ) {
    throw new OAuthError(
      "invalid_request",
      "Authorization server does not support PKCE S256",
    );
  }

  const authorizationUrl = metadata?.authorization_endpoint
    ? new URL(metadata.authorization_endpoint)
    : new URL("/authorize", issuerUrl);

  const { code_verifier, code_challenge } = await generatePKCEChallenge();

  authorizationUrl.searchParams.set("response_type", "code");
  authorizationUrl.searchParams.set("client_id", clientInformation.client_id);
  authorizationUrl.searchParams.set("code_challenge", code_challenge);
  authorizationUrl.searchParams.set("code_challenge_method", "S256");
  authorizationUrl.searchParams.set("redirect_uri", validatedRedirect.href);

  if (state) {
    authorizationUrl.searchParams.set("state", state);
  }
  if (scope) {
    authorizationUrl.searchParams.set("scope", scope);
  }
  if (resource) {
    authorizationUrl.searchParams.set("resource", resourceIdentifier(resource));
  }

  return { authorizationUrl, codeVerifier: code_verifier };
}

export interface ExchangeAuthorizationOptions {
  metadata?: OAuthMetadata | undefined;
  clientInformation: OAuthClientInformation;
  authorizationCode: string;
  codeVerifier: string;
  redirectUri: string | URL;
  resource?: string | URL | undefined;
  addClientAuthentication?: OAuthClientProvider["addClientAuthentication"] | undefined;
  fetchFn?: FetchLike | undefined;
  /** Allow HTTP and private/loopback/link-local addresses (default: `false`). */
  allowPrivateAddresses?: boolean | undefined;
}

/**
 * Exchange an authorization code and PKCE code verifier for OAuth tokens.
 */
export async function exchangeAuthorization(
  issuerUrl: string | URL,
  {
    metadata,
    clientInformation,
    authorizationCode,
    codeVerifier,
    redirectUri,
    resource,
    addClientAuthentication,
    fetchFn = fetch,
    allowPrivateAddresses,
  }: ExchangeAuthorizationOptions,
): Promise<OAuthTokens> {
  const tokenEndpoint = assertSafeUrl(
    metadata?.token_endpoint
      ? new URL(metadata.token_endpoint)
      : new URL("/token", issuerUrl),
    { allowPrivateAddresses },
  );

  const headers = new Headers({
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  });
  const params = new URLSearchParams({
    grant_type: "authorization_code",
    code: authorizationCode,
    code_verifier: codeVerifier,
    redirect_uri: String(redirectUri),
  });
  if (resource) {
    params.set("resource", resourceIdentifier(resource));
  }

  await applyClientAuthentication(
    headers,
    params,
    tokenEndpoint,
    clientInformation,
    metadata,
    addClientAuthentication,
  );

  return requestTokens(fetchFn, tokenEndpoint, headers, params);
}

export interface RefreshAuthorizationOptions {
  metadata?: OAuthMetadata | undefined;
  clientInformation: OAuthClientInformation;
  refreshToken: string;
  signal?: AbortSignal | undefined;
  resource?: string | URL | undefined;
  scope?: string | undefined;
  addClientAuthentication?: OAuthClientProvider["addClientAuthentication"] | undefined;
  fetchFn?: FetchLike | undefined;
  /** Allow HTTP and private/loopback/link-local addresses (default: `false`). */
  allowPrivateAddresses?: boolean | undefined;
}

/**
 * Refresh an OAuth access token using a refresh token.
 */
export async function refreshAuthorization(
  issuerUrl: string | URL,
  {
    metadata,
    clientInformation,
    refreshToken,
    signal,
    resource,
    scope,
    addClientAuthentication,
    fetchFn = fetch,
    allowPrivateAddresses,
  }: RefreshAuthorizationOptions,
): Promise<OAuthTokens> {
  const tokenEndpoint = assertSafeUrl(
    metadata?.token_endpoint
      ? new URL(metadata.token_endpoint)
      : new URL("/token", issuerUrl),
    { allowPrivateAddresses },
  );

  const headers = new Headers({
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  });
  const params = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: refreshToken,
  });
  if (resource) {
    params.set("resource", resourceIdentifier(resource));
  }
  if (scope) {
    params.set("scope", scope);
  }

  await applyClientAuthentication(
    headers,
    params,
    tokenEndpoint,
    clientInformation,
    metadata,
    addClientAuthentication,
  );

  const tokens = await requestTokens(fetchFn, tokenEndpoint, headers, params, signal);
  // Preserve existing refresh_token if the server did not rotate it.
  if (!tokens.refresh_token) {
    tokens.refresh_token = refreshToken;
  }
  return tokens;
}

export interface FetchTokenOptions {
  metadata?: OAuthMetadata | undefined;
  clientInformation?: OAuthClientInformation | undefined;
  params: URLSearchParams;
  resource?: string | URL | undefined;
  /** Optional explicit token endpoint override (takes precedence over `metadata.token_endpoint`). */
  tokenEndpoint?: string | URL | undefined;
  addClientAuthentication?: OAuthClientProvider["addClientAuthentication"] | undefined;
  fetchFn?: FetchLike | undefined;
  /** Allow HTTP and private/loopback/link-local addresses (default: `false`). */
  allowPrivateAddresses?: boolean | undefined;
}

/**
 * Execute a custom token endpoint grant (such as `client_credentials`,
 * RFC 7523 `jwt-bearer`, or RFC 8693 `token-exchange`).
 */
export async function fetchToken(
  issuerUrl: string | URL,
  {
    metadata,
    clientInformation,
    params: inputParams,
    resource,
    tokenEndpoint: explicitTokenEndpoint,
    addClientAuthentication,
    fetchFn = fetch,
    allowPrivateAddresses,
  }: FetchTokenOptions,
): Promise<OAuthTokens> {
  const tokenEndpoint = assertSafeUrl(
    explicitTokenEndpoint
      ? new URL(explicitTokenEndpoint)
      : metadata?.token_endpoint
        ? new URL(metadata.token_endpoint)
        : new URL("/token", issuerUrl),
    { allowPrivateAddresses },
  );

  const headers = new Headers({
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  });
  const params = new URLSearchParams(inputParams);
  if (resource && !params.has("resource")) {
    params.set("resource", resourceIdentifier(resource));
  }

  await applyClientAuthentication(
    headers,
    params,
    tokenEndpoint,
    clientInformation,
    metadata,
    addClientAuthentication,
  );

  return requestTokens(fetchFn, tokenEndpoint, headers, params);
}

function coversScopes(
  granted: string | undefined,
  required: string | undefined,
): boolean {
  if (!required) return true;
  if (!granted) return true; // AS omitted scope field; assume granted
  const grantedSet = new Set(granted.split(/\s+/).filter(Boolean));
  return required
    .split(/\s+/)
    .filter(Boolean)
    .every((s) => grantedSet.has(s));
}

export interface AuthOptions {
  serverUrl: string | URL;
  authorizationCode?: string | undefined;
  scope?: string | undefined;
  resourceMetadataUrl?: string | URL | undefined;
  fetchFn?: FetchLike | undefined;
  /** Allow HTTP and private/loopback/link-local addresses (default: `false`). */
  allowPrivateAddresses?: boolean | undefined;
}

/**
 * Full MCP-compatible OAuth 2.1 client orchestrator.
 *
 * 1. Discovers Protected Resource Metadata (RFC 9728).
 * 2. Discovers Authorization Server Metadata (RFC 8414 / OIDC).
 * 3. Resolves client identity: pre-registered -> CIMD -> DCR (or clientless for workload grants).
 * 4. Exchanges an `authorizationCode`, refreshes existing tokens, runs
 *    `prepareTokenRequest` (`client_credentials`, `jwt-bearer`, `token-exchange`),
 *    or initiates PKCE S256 redirect via `provider.redirectToAuthorization()`.
 */
export async function auth(
  provider: OAuthClientProvider,
  {
    serverUrl,
    authorizationCode,
    scope,
    resourceMetadataUrl,
    fetchFn = fetch,
    allowPrivateAddresses,
  }: AuthOptions,
): Promise<AuthResult> {
  const resource = resourceIdentifier(serverUrl);
  let resourceMetadata: OAuthProtectedResourceMetadata | undefined;
  try {
    resourceMetadata = await discoverOAuthProtectedResourceMetadata(
      serverUrl,
      { resourceMetadataUrl, allowPrivateAddresses },
      fetchFn,
    );
  } catch (error) {
    // Never swallow SSRF / protocol policy errors.
    if (error instanceof OAuthError) {
      throw error;
    }
    // Server may not serve RFC 9728 metadata; fall back to server origin as AS.
  }

  const authorizationServerUrl = resourceMetadata?.authorization_servers?.[0]
    ? new URL(resourceMetadata.authorization_servers[0])
    : new URL("/", typeof serverUrl === "string" ? new URL(serverUrl) : serverUrl);

  const explicitTokenEndpoint = provider.tokenEndpoint
    ? assertSafeUrl(provider.tokenEndpoint, { allowPrivateAddresses })
    : undefined;

  const metadata = explicitTokenEndpoint
    ? undefined
    : await discoverAuthorizationServerMetadata(
        authorizationServerUrl,
        { allowPrivateAddresses },
        fetchFn,
      );

  // Client identification priority per MCP 2025-11-25:
  // 1. Pre-registered clientInformation()
  // 2. Clientless workload identity grant (prepareTokenRequest without CIMD/DCR)
  // 3. Client ID Metadata Document (CIMD) when AS supports it
  // 4. Dynamic Client Registration (RFC 7591)
  let clientInformation = await provider.clientInformation();
  const isClientlessGrant =
    !clientInformation &&
    authorizationCode === undefined &&
    provider.prepareTokenRequest !== undefined &&
    !provider.clientMetadataUrl &&
    !provider.saveClientInformation;

  if (!clientInformation && !isClientlessGrant) {
    if (
      provider.clientMetadataUrl &&
      metadata?.client_id_metadata_document_supported === true
    ) {
      if (!isValidClientMetadataUrl(provider.clientMetadataUrl)) {
        throw new OAuthError(
          "invalid_client_metadata",
          "clientMetadataUrl must be an HTTPS URL with a non-root path",
        );
      }
      clientInformation = { client_id: provider.clientMetadataUrl };
    } else if (metadata?.registration_endpoint || !authorizationCode) {
      if (!metadata?.registration_endpoint && !provider.saveClientInformation) {
        throw new OAuthError(
          "invalid_client",
          "No client information available and authorization server does not support dynamic registration",
        );
      }
      const registered = await registerClient(authorizationServerUrl, {
        metadata,
        clientMetadata: provider.clientMetadata,
        fetchFn,
        allowPrivateAddresses,
      });
      await provider.saveClientInformation?.(registered);
      clientInformation = registered;
    } else {
      throw new OAuthError(
        "invalid_client",
        "Client information is required to exchange authorization code",
      );
    }
  }

  // Step A: Completing an authorization code callback.
  if (authorizationCode !== undefined) {
    if (!clientInformation) {
      throw new OAuthError(
        "invalid_client",
        "Client information is required to exchange authorization code",
      );
    }
    if (!provider.redirectUrl) {
      throw new OAuthError(
        "invalid_request",
        "redirectUrl is required to exchange an authorization code",
      );
    }
    const codeVerifier = await provider.codeVerifier();
    const tokens = await exchangeAuthorization(authorizationServerUrl, {
      metadata,
      clientInformation,
      authorizationCode,
      codeVerifier,
      redirectUri: provider.redirectUrl,
      resource,
      addClientAuthentication: provider.addClientAuthentication?.bind(provider),
      fetchFn,
      allowPrivateAddresses,
    });
    await provider.saveTokens(tokens);
    return "AUTHORIZED";
  }

  const effectiveScope =
    scope ??
    resourceMetadata?.scopes_supported?.join(" ") ??
    provider.clientMetadata.scope;

  // Step B: Try refreshing an existing refresh_token if available.
  const existingTokens = await provider.tokens();
  if (existingTokens?.refresh_token && clientInformation) {
    let refreshed: OAuthTokens | undefined;
    try {
      refreshed = await refreshAuthorization(authorizationServerUrl, {
        metadata,
        clientInformation,
        refreshToken: existingTokens.refresh_token,
        resource,
        scope,
        addClientAuthentication: provider.addClientAuthentication?.bind(provider),
        fetchFn,
        allowPrivateAddresses,
      });
    } catch (error) {
      if (!(error instanceof TokenEndpointError) || error.retryable) throw error;
      await provider.invalidateCredentials?.(error.errorCode === "invalid_client" ? "all" : "tokens");
    }
    if (refreshed && coversScopes(refreshed.scope, scope)) {
      await provider.saveTokens(refreshed);
      return "AUTHORIZED";
    }
    // A rejected grant or insufficient scope requires re-authorization.
  }

  // Step C: Non-interactive grant via provider.prepareTokenRequest
  // (e.g. client_credentials, private_key_jwt, jwt-bearer, token-exchange).
  if (provider.prepareTokenRequest) {
    const tokenParams = await provider.prepareTokenRequest(effectiveScope);
    if (tokenParams) {
      const tokens = await fetchToken(authorizationServerUrl, {
        metadata,
        clientInformation,
        params: tokenParams,
        resource,
        tokenEndpoint: explicitTokenEndpoint,
        addClientAuthentication: provider.addClientAuthentication?.bind(provider),
        fetchFn,
        allowPrivateAddresses,
      });
      await provider.saveTokens(tokens);
      return "AUTHORIZED";
    }
  }

  // Step D: Interactive Authorization Code + PKCE S256 flow.
  if (!clientInformation) {
    throw new OAuthError(
      "invalid_client",
      "Client information is required for interactive OAuth authorization",
    );
  }
  if (!provider.redirectUrl) {
    throw new OAuthError(
      "invalid_request",
      "redirectUrl is required for interactive OAuth authorization",
    );
  }
  const state = provider.state ? await provider.state() : undefined;
  const { authorizationUrl, codeVerifier } = await startAuthorization(
    authorizationServerUrl,
    {
      metadata,
      clientInformation,
      redirectUrl: provider.redirectUrl,
      scope: effectiveScope,
      state,
      resource,
    },
  );
  await provider.saveCodeVerifier(codeVerifier);
  await provider.redirectToAuthorization(authorizationUrl);
  return "REDIRECT";
}
