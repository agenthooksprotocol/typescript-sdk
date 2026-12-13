/**
 * MCP-aligned OAuth 2.1 types and errors (RFC 9728, RFC 8414, RFC 7591, RFC 8707, CIMD).
 *
 * Structurally compatible with `@modelcontextprotocol/sdk/client/auth.js` so
 * existing MCP `OAuthClientProvider` implementations work with zero adapter.
 */

export interface OAuthTokens {
  access_token: string;
  token_type: string;
  id_token?: string;
  expires_in?: number;
  scope?: string;
  refresh_token?: string;
  [key: string]: unknown;
}

export interface OAuthClientMetadata {
  redirect_uris?: (string | URL)[];
  token_endpoint_auth_method?: string;
  grant_types?: string[];
  response_types?: string[];
  client_name?: string;
  client_uri?: string;
  logo_uri?: string;
  scope?: string;
  contacts?: string[];
  tos_uri?: string;
  policy_uri?: string;
  jwks_uri?: string;
  jwks?: Record<string, unknown>;
  software_id?: string;
  software_version?: string;
  software_statement?: string;
  [key: string]: unknown;
}

export interface OAuthClientInformation {
  client_id: string;
  client_secret?: string;
}

export interface OAuthClientInformationFull
  extends OAuthClientInformation,
    OAuthClientMetadata {
  client_id_issued_at?: number;
  client_secret_expires_at?: number;
}

export interface OAuthProtectedResourceMetadata {
  resource: string;
  authorization_servers?: string[];
  jwks_uri?: string;
  scopes_supported?: string[];
  bearer_methods_supported?: string[];
  resource_signing_alg_values_supported?: string[];
  resource_name?: string;
  resource_documentation?: string;
  resource_policy_uri?: string;
  resource_tos_uri?: string;
  tls_client_certificate_bound_access_tokens?: boolean;
  authorization_details_types_supported?: string[];
  dpop_signing_alg_values_supported?: string[];
  dpop_bound_access_tokens_required?: boolean;
  [key: string]: unknown;
}

export interface OAuthMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint?: string;
  scopes_supported?: string[];
  response_types_supported?: string[];
  response_modes_supported?: string[];
  grant_types_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  token_endpoint_auth_signing_alg_values_supported?: string[];
  service_documentation?: string;
  revocation_endpoint?: string;
  revocation_endpoint_auth_methods_supported?: string[];
  introspection_endpoint?: string;
  introspection_endpoint_auth_methods_supported?: string[];
  authorization_response_iss_parameter_supported?: boolean;
  code_challenge_methods_supported?: string[];
  client_id_metadata_document_supported?: boolean;
  [key: string]: unknown;
}

export type AuthResult = "AUTHORIZED" | "REDIRECT";

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface WWWAuthenticateChallenge {
  scheme: string;
  params: Record<string, string>;
  error?: string;
  errorDescription?: string;
  resourceMetadata?: string;
  scope?: string;
}

export class OAuthError extends Error {
  readonly errorCode: string;
  readonly errorDescription?: string;
  readonly errorUri?: string;

  constructor(
    errorCode: string,
    errorDescription?: string,
    errorUri?: string,
  ) {
    super(errorDescription ? `${errorCode}: ${errorDescription}` : errorCode);
    this.name = "OAuthError";
    this.errorCode = errorCode;
    if (errorDescription !== undefined) this.errorDescription = errorDescription;
    if (errorUri !== undefined) this.errorUri = errorUri;
  }
}

const TOKEN_REJECTIONS = new Set([
  "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
  "unsupported_grant_type", "invalid_scope", "invalid_target", "access_denied",
]);

/** Non-success token response. Never retains the response body or description. */
export class TokenEndpointError extends OAuthError {
  readonly retryable: boolean;

  constructor(
    readonly status: number,
    readonly retryAfter: string | undefined,
    readonly oauthError: string | undefined,
    readonly refresh: boolean,
  ) {
    super(oauthError ?? "server_error");
    this.name = "TokenEndpointError";
    this.message = `OAuth token endpoint returned HTTP ${status}`;
    this.retryable = status === 408 || status === 429 ||
      (status >= 500 && status <= 599) || !TOKEN_REJECTIONS.has(this.errorCode);
  }
}

export class UnauthorizedError extends Error {
  constructor(message = "Unauthorized") {
    super(message);
    this.name = "UnauthorizedError";
  }
}

/**
 * Client-side OAuth provider interface, structurally matching
 * `@modelcontextprotocol/sdk/client/auth.js` `OAuthClientProvider`.
 */
export interface OAuthClientProvider {
  readonly redirectUrl?: string | URL | undefined;
  readonly clientMetadata: OAuthClientMetadata;
  clientMetadataUrl?: string | undefined;
  /** Optional explicit token endpoint override (bypasses AS metadata discovery). */
  readonly tokenEndpoint?: string | URL | undefined;
  state?(): string | Promise<string>;
  clientInformation():
    | OAuthClientInformation
    | undefined
    | Promise<OAuthClientInformation | undefined>;
  saveClientInformation?(
    clientInformation: OAuthClientInformationFull,
  ): void | Promise<void>;
  tokens(): OAuthTokens | undefined | Promise<OAuthTokens | undefined>;
  saveTokens(tokens: OAuthTokens): void | Promise<void>;
  redirectToAuthorization(authorizationUrl: URL): void | Promise<void>;
  saveCodeVerifier(codeVerifier: string): void | Promise<void>;
  codeVerifier(): string | Promise<string>;
  invalidateCredentials?(
    scope: "all" | "client" | "tokens" | "verifier",
  ): void | Promise<void>;
  prepareTokenRequest?(
    scope?: string,
  ): URLSearchParams | undefined | Promise<URLSearchParams | undefined>;
  addClientAuthentication?(
    headers: Headers,
    params: URLSearchParams,
    url: string | URL,
    metadata?: OAuthMetadata,
  ): void | Promise<void>;
}
