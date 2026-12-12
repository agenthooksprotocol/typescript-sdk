/**
 * Built-in `OAuthClientProvider` implementations:
 * - `ClientCredentialsProvider`: unattended OAuth 2.0 `client_credentials` grant
 * - `PrivateKeyJwtProvider`: RFC 7523 `private_key_jwt` client authentication (Web Crypto, zero dependencies)
 * - `JwtBearerProvider`: RFC 7523 `urn:ietf:params:oauth:grant-type:jwt-bearer` workload identity grant
 * - `TokenExchangeProvider`: RFC 8693 `urn:ietf:params:oauth:grant-type:token-exchange` (including ID-JAG / EMA)
 * - `InMemoryOAuthClientProvider`: simple in-memory provider for interactive flows and testing
 */

import {
  OAuthError,
  type OAuthClientInformation,
  type OAuthClientInformationFull,
  type OAuthClientMetadata,
  type OAuthClientProvider,
  type OAuthMetadata,
  type OAuthTokens,
} from "./types.js";

export const JWT_BEARER_CLIENT_ASSERTION_TYPE =
  "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
export const JWT_BEARER_GRANT_TYPE =
  "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const TOKEN_EXCHANGE_GRANT_TYPE =
  "urn:ietf:params:oauth:grant-type:token-exchange";

export const TOKEN_TYPE_ACCESS_TOKEN =
  "urn:ietf:params:oauth:token-type:access_token";
export const TOKEN_TYPE_REFRESH_TOKEN =
  "urn:ietf:params:oauth:token-type:refresh_token";
export const TOKEN_TYPE_ID_TOKEN =
  "urn:ietf:params:oauth:token-type:id_token";
export const TOKEN_TYPE_JWT =
  "urn:ietf:params:oauth:token-type:jwt";
export const TOKEN_TYPE_ID_JAG =
  "urn:ietf:params:oauth:token-type:id-jag";

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function encodeJsonBase64Url(value: unknown): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

function decodePemPkcs8(pem: string): Uint8Array<ArrayBuffer> {
  const base64 = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  if (!base64) {
    throw new OAuthError("invalid_client", "Empty PEM private key");
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function randomJti(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function isCryptoKey(value: unknown): value is CryptoKey {
  if (typeof CryptoKey !== "undefined" && value instanceof CryptoKey) {
    return true;
  }
  return (
    typeof value === "object" &&
    value !== null &&
    "type" in value &&
    "algorithm" in value &&
    "usages" in value
  );
}

function applyBasicOrPostClientAuth(
  headers: Headers,
  params: URLSearchParams,
  clientInformation: OAuthClientInformation,
  authMethod?: "client_secret_basic" | "client_secret_post" | "none",
): void {
  const { client_id, client_secret } = clientInformation;
  if (authMethod === "none") {
    params.set("client_id", client_id);
    return;
  }
  if (authMethod === "client_secret_post") {
    params.set("client_id", client_id);
    if (client_secret) params.set("client_secret", client_secret);
  } else if (client_secret) {
    const credentials = `${encodeURIComponent(client_id)}:${encodeURIComponent(client_secret)}`;
    headers.set("Authorization", `Basic ${btoa(credentials)}`);
  } else {
    params.set("client_id", client_id);
  }
}

export interface ClientCredentialsProviderOptions {
  clientId: string;
  clientSecret: string;
  scope?: string;
  clientName?: string;
  additionalParams?: Record<string, string>;
  tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post";
}

/**
 * Built-in `OAuthClientProvider` for unattended `client_credentials` flows
 * (matching `@modelcontextprotocol/sdk`'s `ClientCredentialsProvider`).
 */
export class ClientCredentialsProvider implements OAuthClientProvider {
  readonly redirectUrl = undefined;
  readonly clientMetadata: OAuthClientMetadata;
  readonly #clientInformation: OAuthClientInformation;
  readonly #scope: string | undefined;
  readonly #additionalParams: Record<string, string> | undefined;
  readonly #authMethod: "client_secret_basic" | "client_secret_post" | undefined;
  #tokens: OAuthTokens | undefined;

  constructor(options: ClientCredentialsProviderOptions) {
    this.#clientInformation = {
      client_id: options.clientId,
      client_secret: options.clientSecret,
    };
    this.#scope = options.scope;
    this.#additionalParams = options.additionalParams;
    this.#authMethod = options.tokenEndpointAuthMethod;
    this.clientMetadata = {
      grant_types: ["client_credentials"],
      ...(options.tokenEndpointAuthMethod
        ? { token_endpoint_auth_method: options.tokenEndpointAuthMethod }
        : {}),
      ...(options.clientName ? { client_name: options.clientName } : {}),
      ...(options.scope ? { scope: options.scope } : {}),
    };
  }

  clientInformation(): OAuthClientInformation {
    return this.#clientInformation;
  }

  tokens(): OAuthTokens | undefined {
    return this.#tokens;
  }

  saveTokens(tokens: OAuthTokens): void {
    this.#tokens = tokens;
  }

  redirectToAuthorization(): never {
    throw new OAuthError(
      "unsupported_grant_type",
      "ClientCredentialsProvider does not support interactive authorization redirects",
    );
  }

  saveCodeVerifier(): void {
    // Not used for client_credentials.
  }

  codeVerifier(): string {
    return "";
  }

  invalidateCredentials(
    scope: "all" | "client" | "tokens" | "verifier",
  ): void {
    if (scope === "all" || scope === "tokens") {
      this.#tokens = undefined;
    }
  }

  prepareTokenRequest(scope?: string): URLSearchParams {
    const params = new URLSearchParams({ grant_type: "client_credentials" });
    const effectiveScope = scope ?? this.#scope;
    if (effectiveScope) {
      params.set("scope", effectiveScope);
    }
    if (this.#additionalParams) {
      for (const [k, v] of Object.entries(this.#additionalParams)) {
        params.set(k, v);
      }
    }
    return params;
  }

  addClientAuthentication(headers: Headers, params: URLSearchParams): void {
    const { client_id, client_secret } = this.#clientInformation;
    if (this.#authMethod === "client_secret_post") {
      params.set("client_id", client_id);
      if (client_secret) params.set("client_secret", client_secret);
    } else if (client_secret) {
      const credentials = `${encodeURIComponent(client_id)}:${encodeURIComponent(client_secret)}`;
      headers.set("Authorization", `Basic ${btoa(credentials)}`);
    } else {
      params.set("client_id", client_id);
    }
  }
}

export interface InMemoryOAuthClientProviderOptions {
  redirectUrl?: string | URL;
  clientMetadata: OAuthClientMetadata;
  clientMetadataUrl?: string;
  clientInformation?: OAuthClientInformation;
  tokens?: OAuthTokens;
  onRedirect?: (authorizationUrl: URL) => void | Promise<void>;
  state?: () => string | Promise<string>;
}

/**
 * Simple in-memory `OAuthClientProvider` for interactive flows and testing.
 */
export class InMemoryOAuthClientProvider implements OAuthClientProvider {
  readonly redirectUrl: string | URL | undefined;
  readonly clientMetadata: OAuthClientMetadata;
  clientMetadataUrl: string | undefined;
  readonly #onRedirect: ((authorizationUrl: URL) => void | Promise<void>) | undefined;
  readonly #stateFn: (() => string | Promise<string>) | undefined;
  #clientInformation: OAuthClientInformation | undefined;
  #tokens: OAuthTokens | undefined;
  #codeVerifier: string | undefined;
  #lastAuthorizationUrl: URL | undefined;

  constructor(options: InMemoryOAuthClientProviderOptions) {
    this.redirectUrl = options.redirectUrl;
    this.clientMetadata = options.clientMetadata;
    this.clientMetadataUrl = options.clientMetadataUrl;
    this.#clientInformation = options.clientInformation;
    this.#tokens = options.tokens;
    this.#onRedirect = options.onRedirect;
    this.#stateFn = options.state;
  }

  get lastAuthorizationUrl(): URL | undefined {
    return this.#lastAuthorizationUrl;
  }

  state(): string | Promise<string> {
    if (this.#stateFn) return this.#stateFn();
    const bytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  clientInformation(): OAuthClientInformation | undefined {
    return this.#clientInformation;
  }

  saveClientInformation(clientInformation: OAuthClientInformationFull): void {
    this.#clientInformation = clientInformation;
  }

  tokens(): OAuthTokens | undefined {
    return this.#tokens;
  }

  saveTokens(tokens: OAuthTokens): void {
    this.#tokens = tokens;
  }

  async redirectToAuthorization(authorizationUrl: URL): Promise<void> {
    this.#lastAuthorizationUrl = authorizationUrl;
    await this.#onRedirect?.(authorizationUrl);
  }

  saveCodeVerifier(codeVerifier: string): void {
    this.#codeVerifier = codeVerifier;
  }

  codeVerifier(): string {
    if (!this.#codeVerifier) {
      throw new Error("No PKCE code verifier saved");
    }
    return this.#codeVerifier;
  }

  invalidateCredentials(
    scope: "all" | "client" | "tokens" | "verifier",
  ): void {
    if (scope === "all" || scope === "tokens") {
      this.#tokens = undefined;
    }
    if (scope === "all" || scope === "client") {
      this.#clientInformation = undefined;
    }
    if (scope === "all" || scope === "verifier") {
      this.#codeVerifier = undefined;
    }
  }
}

export type PrivateKeyJwtAlgorithm =
  | "RS256"
  | "RS384"
  | "RS512"
  | "ES256"
  | "ES384";

interface WebCryptoJwtAlgorithm {
  importAlgorithm: RsaHashedImportParams | EcKeyImportParams;
  signAlgorithm: AlgorithmIdentifier | EcdsaParams;
}

const JWT_ALGORITHMS: Record<PrivateKeyJwtAlgorithm, WebCryptoJwtAlgorithm> = {
  RS256: {
    importAlgorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    signAlgorithm: { name: "RSASSA-PKCS1-v1_5" },
  },
  RS384: {
    importAlgorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384" },
    signAlgorithm: { name: "RSASSA-PKCS1-v1_5" },
  },
  RS512: {
    importAlgorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512" },
    signAlgorithm: { name: "RSASSA-PKCS1-v1_5" },
  },
  ES256: {
    importAlgorithm: { name: "ECDSA", namedCurve: "P-256" },
    signAlgorithm: { name: "ECDSA", hash: "SHA-256" },
  },
  ES384: {
    importAlgorithm: { name: "ECDSA", namedCurve: "P-384" },
    signAlgorithm: { name: "ECDSA", hash: "SHA-384" },
  },
};

export interface ClientAuthenticationContext {
  tokenEndpoint?: string | URL | undefined;
  metadata?: OAuthMetadata | undefined;
}

export interface PrivateKeyJwtProviderOptions {
  clientId: string;
  /** PKCS#8 PEM string, JWK object, or pre-imported `CryptoKey`. */
  privateKey: string | JsonWebKey | CryptoKey;
  algorithm: PrivateKeyJwtAlgorithm;
  keyId?: string | undefined;
  /** Audience (`aud`) claim for the signed JWT assertion. Defaults to the token endpoint URL. */
  tokenEndpointAudience?: string | undefined;
  /** Lifetime in seconds for the signed JWT assertion (default: 300). */
  assertionLifetimeSeconds?: number | undefined;
  scope?: string | undefined;
  clientName?: string | undefined;
  additionalClaims?: Record<string, unknown> | undefined;
  additionalParams?: Record<string, string> | undefined;
}

/**
 * Built-in `OAuthClientProvider` using RFC 7523 `private_key_jwt` client
 * authentication with Web Crypto (`crypto.subtle`, zero external dependencies),
 * mirroring `@modelcontextprotocol/sdk`'s `PrivateKeyJwtProvider`.
 */
export class PrivateKeyJwtProvider implements OAuthClientProvider {
  readonly redirectUrl = undefined;
  readonly clientMetadata: OAuthClientMetadata;
  readonly #clientInformation: OAuthClientInformation;
  readonly #privateKeyInput: string | JsonWebKey | CryptoKey;
  readonly #algorithm: PrivateKeyJwtAlgorithm;
  readonly #keyId: string | undefined;
  readonly #tokenEndpointAudience: string | undefined;
  readonly #assertionLifetimeSeconds: number;
  readonly #scope: string | undefined;
  readonly #additionalClaims: Record<string, unknown> | undefined;
  readonly #additionalParams: Record<string, string> | undefined;
  #importedKeyPromise: Promise<CryptoKey> | undefined;
  #tokens: OAuthTokens | undefined;

  constructor(options: PrivateKeyJwtProviderOptions) {
    if (!(options.algorithm in JWT_ALGORITHMS)) {
      throw new OAuthError(
        "invalid_client",
        `Unsupported private_key_jwt algorithm: ${String(options.algorithm)}`,
      );
    }
    this.#clientInformation = { client_id: options.clientId };
    this.#privateKeyInput = options.privateKey;
    this.#algorithm = options.algorithm;
    this.#keyId = options.keyId;
    this.#tokenEndpointAudience = options.tokenEndpointAudience;
    this.#assertionLifetimeSeconds = options.assertionLifetimeSeconds ?? 300;
    this.#scope = options.scope;
    this.#additionalClaims = options.additionalClaims;
    this.#additionalParams = options.additionalParams;
    this.clientMetadata = {
      grant_types: ["client_credentials"],
      token_endpoint_auth_method: "private_key_jwt",
      ...(options.clientName ? { client_name: options.clientName } : {}),
      ...(options.scope ? { scope: options.scope } : {}),
    };
  }

  clientInformation(): OAuthClientInformation {
    return this.#clientInformation;
  }

  tokens(): OAuthTokens | undefined {
    return this.#tokens;
  }

  saveTokens(tokens: OAuthTokens): void {
    this.#tokens = tokens;
  }

  redirectToAuthorization(): never {
    throw new OAuthError(
      "unsupported_grant_type",
      "PrivateKeyJwtProvider does not support interactive authorization redirects",
    );
  }

  saveCodeVerifier(): void {
    // Not used for private_key_jwt client_credentials.
  }

  codeVerifier(): string {
    return "";
  }

  invalidateCredentials(
    scope: "all" | "client" | "tokens" | "verifier",
  ): void {
    if (scope === "all" || scope === "tokens") {
      this.#tokens = undefined;
    }
  }

  prepareTokenRequest(scope?: string): URLSearchParams {
    const params = new URLSearchParams({ grant_type: "client_credentials" });
    const effectiveScope = scope ?? this.#scope;
    if (effectiveScope) {
      params.set("scope", effectiveScope);
    }
    if (this.#additionalParams) {
      for (const [k, v] of Object.entries(this.#additionalParams)) {
        params.set(k, v);
      }
    }
    return params;
  }

  #getSigningKey(): Promise<CryptoKey> {
    if (!this.#importedKeyPromise) {
      const { importAlgorithm } = JWT_ALGORITHMS[this.#algorithm];
      const input = this.#privateKeyInput;
      if (isCryptoKey(input)) {
        this.#importedKeyPromise = Promise.resolve(input);
      } else if (typeof input === "string") {
        this.#importedKeyPromise = globalThis.crypto.subtle.importKey(
          "pkcs8",
          decodePemPkcs8(input),
          importAlgorithm,
          false,
          ["sign"],
        );
      } else {
        this.#importedKeyPromise = globalThis.crypto.subtle.importKey(
          "jwk",
          input,
          importAlgorithm,
          false,
          ["sign"],
        );
      }
    }
    return this.#importedKeyPromise;
  }

  /** Sign a short-lived RFC 7523 client assertion JWT for `audience`. */
  async createClientAssertion(audience: string): Promise<string> {
    const header: Record<string, string> = {
      alg: this.#algorithm,
      typ: "JWT",
    };
    if (this.#keyId) {
      header.kid = this.#keyId;
    }

    const now = Math.floor(Date.now() / 1000);
    const payload: Record<string, unknown> = {
      ...(this.#additionalClaims ?? {}),
      iss: this.#clientInformation.client_id,
      sub: this.#clientInformation.client_id,
      aud: audience,
      jti: randomJti(),
      iat: now,
      exp: now + this.#assertionLifetimeSeconds,
    };

    const signingInput = `${encodeJsonBase64Url(header)}.${encodeJsonBase64Url(payload)}`;
    const key = await this.#getSigningKey();
    const { signAlgorithm } = JWT_ALGORITHMS[this.#algorithm];
    const signature = await globalThis.crypto.subtle.sign(
      signAlgorithm,
      key,
      new TextEncoder().encode(signingInput),
    );
    return `${signingInput}.${toBase64Url(new Uint8Array(signature))}`;
  }

  async addClientAuthentication(
    _headers: Headers,
    params: URLSearchParams,
    urlOrContext?: string | URL | ClientAuthenticationContext,
    metadata?: OAuthMetadata,
  ): Promise<void> {
    let resolvedEndpoint: string | undefined;
    let resolvedMetadata = metadata;
    if (typeof urlOrContext === "string" || urlOrContext instanceof URL) {
      resolvedEndpoint = String(urlOrContext);
    } else if (urlOrContext && typeof urlOrContext === "object") {
      if (urlOrContext.tokenEndpoint !== undefined) {
        resolvedEndpoint = String(urlOrContext.tokenEndpoint);
      }
      if (!resolvedMetadata && urlOrContext.metadata) {
        resolvedMetadata = urlOrContext.metadata;
      }
    }

    const audience =
      this.#tokenEndpointAudience ??
      resolvedEndpoint ??
      resolvedMetadata?.token_endpoint ??
      resolvedMetadata?.issuer;

    if (!audience) {
      throw new OAuthError(
        "invalid_request",
        "Cannot determine private_key_jwt audience: provide tokenEndpoint or tokenEndpointAudience",
      );
    }

    const assertion = await this.createClientAssertion(audience);
    params.set("client_assertion_type", JWT_BEARER_CLIENT_ASSERTION_TYPE);
    params.set("client_assertion", assertion);
  }
}

export interface JwtBearerProviderOptions {
  /** Supplies the signed JWT assertion (e.g. workload identity JWT or ID-JAG). */
  assertion: string | (() => string | Promise<string>);
  scope?: string | undefined;
  resource?: string | URL | undefined;
  /** Optional explicit token endpoint override; otherwise discovered via PRM / AS metadata. */
  tokenEndpoint?: string | URL | undefined;
  clientId?: string | undefined;
  clientSecret?: string | undefined;
  tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post" | "none" | undefined;
  addClientAuthentication?: OAuthClientProvider["addClientAuthentication"] | undefined;
  clientName?: string | undefined;
  additionalParams?: Record<string, string> | undefined;
}

/**
 * Built-in `OAuthClientProvider` for RFC 7523 JWT Bearer Authorization Grant
 * (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`).
 *
 * Supports clientless workload identity (no `clientId`) as well as optional
 * client authentication (`clientId` / `clientSecret` / custom `addClientAuthentication`).
 */
export class JwtBearerProvider implements OAuthClientProvider {
  readonly redirectUrl = undefined;
  readonly tokenEndpoint: string | URL | undefined;
  readonly clientMetadata: OAuthClientMetadata;
  readonly #assertion: string | (() => string | Promise<string>);
  readonly #scope: string | undefined;
  readonly #resource: string | URL | undefined;
  readonly #clientInformation: OAuthClientInformation | undefined;
  readonly #authMethod: "client_secret_basic" | "client_secret_post" | "none" | undefined;
  readonly #customClientAuth: OAuthClientProvider["addClientAuthentication"] | undefined;
  readonly #additionalParams: Record<string, string> | undefined;
  #tokens: OAuthTokens | undefined;

  constructor(options: JwtBearerProviderOptions) {
    this.#assertion = options.assertion;
    this.#scope = options.scope;
    this.#resource = options.resource;
    this.tokenEndpoint = options.tokenEndpoint;
    this.#clientInformation = options.clientId
      ? {
          client_id: options.clientId,
          ...(options.clientSecret !== undefined
            ? { client_secret: options.clientSecret }
            : {}),
        }
      : undefined;
    this.#authMethod = options.tokenEndpointAuthMethod;
    this.#customClientAuth = options.addClientAuthentication;
    this.#additionalParams = options.additionalParams;
    this.clientMetadata = {
      grant_types: [JWT_BEARER_GRANT_TYPE],
      ...(options.tokenEndpointAuthMethod
        ? { token_endpoint_auth_method: options.tokenEndpointAuthMethod }
        : {}),
      ...(options.clientName ? { client_name: options.clientName } : {}),
      ...(options.scope ? { scope: options.scope } : {}),
    };
  }

  clientInformation(): OAuthClientInformation | undefined {
    return this.#clientInformation;
  }

  tokens(): OAuthTokens | undefined {
    return this.#tokens;
  }

  saveTokens(tokens: OAuthTokens): void {
    this.#tokens = tokens;
  }

  redirectToAuthorization(): never {
    throw new OAuthError(
      "unsupported_grant_type",
      "JwtBearerProvider does not support interactive authorization redirects",
    );
  }

  saveCodeVerifier(): void {
    // Not used for jwt-bearer grant.
  }

  codeVerifier(): string {
    return "";
  }

  invalidateCredentials(
    scope: "all" | "client" | "tokens" | "verifier",
  ): void {
    if (scope === "all" || scope === "tokens") {
      this.#tokens = undefined;
    }
  }

  async prepareTokenRequest(scope?: string): Promise<URLSearchParams> {
    const assertion =
      typeof this.#assertion === "function"
        ? await this.#assertion()
        : this.#assertion;
    const params = new URLSearchParams({
      grant_type: JWT_BEARER_GRANT_TYPE,
      assertion,
    });
    const effectiveScope = scope ?? this.#scope;
    if (effectiveScope) {
      params.set("scope", effectiveScope);
    }
    if (this.#resource !== undefined) {
      params.set("resource", String(this.#resource));
    }
    if (this.#additionalParams) {
      for (const [k, v] of Object.entries(this.#additionalParams)) {
        params.set(k, v);
      }
    }
    return params;
  }

  async addClientAuthentication(
    headers: Headers,
    params: URLSearchParams,
    url: string | URL,
    metadata?: OAuthMetadata,
  ): Promise<void> {
    if (this.#customClientAuth) {
      await this.#customClientAuth(headers, params, url, metadata);
      return;
    }
    if (this.#clientInformation) {
      applyBasicOrPostClientAuth(
        headers,
        params,
        this.#clientInformation,
        this.#authMethod,
      );
    }
  }
}

export interface TokenExchangeProviderOptions {
  /** Supplies the subject token (e.g. OIDC ID token, workload JWT, or access token). */
  subjectToken: string | (() => string | Promise<string>);
  /** URN identifying the type of `subjectToken` (e.g. `urn:ietf:params:oauth:token-type:id_token`). */
  subjectTokenType: string;
  actorToken?: string | (() => string | Promise<string>) | undefined;
  actorTokenType?: string | undefined;
  /** Desired output token type URN (e.g. `urn:ietf:params:oauth:token-type:access_token` or `urn:ietf:params:oauth:token-type:id-jag`). */
  requestedTokenType?: string | undefined;
  resource?: string | URL | undefined;
  audience?: string | undefined;
  scope?: string | undefined;
  /** Optional explicit token endpoint override; otherwise discovered via PRM / AS metadata. */
  tokenEndpoint?: string | URL | undefined;
  clientId?: string | undefined;
  clientSecret?: string | undefined;
  tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post" | "none" | undefined;
  addClientAuthentication?: OAuthClientProvider["addClientAuthentication"] | undefined;
  clientName?: string | undefined;
  additionalParams?: Record<string, string> | undefined;
}

/**
 * Built-in `OAuthClientProvider` for RFC 8693 OAuth 2.0 Token Exchange
 * (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`), supporting
 * workload identity federation and Enterprise-Managed Authorization (ID-JAG).
 */
export class TokenExchangeProvider implements OAuthClientProvider {
  readonly redirectUrl = undefined;
  readonly tokenEndpoint: string | URL | undefined;
  readonly clientMetadata: OAuthClientMetadata;
  readonly #subjectToken: string | (() => string | Promise<string>);
  readonly #subjectTokenType: string;
  readonly #actorToken: string | (() => string | Promise<string>) | undefined;
  readonly #actorTokenType: string | undefined;
  readonly #requestedTokenType: string | undefined;
  readonly #resource: string | URL | undefined;
  readonly #audience: string | undefined;
  readonly #scope: string | undefined;
  readonly #clientInformation: OAuthClientInformation | undefined;
  readonly #authMethod: "client_secret_basic" | "client_secret_post" | "none" | undefined;
  readonly #customClientAuth: OAuthClientProvider["addClientAuthentication"] | undefined;
  readonly #additionalParams: Record<string, string> | undefined;
  #tokens: OAuthTokens | undefined;

  constructor(options: TokenExchangeProviderOptions) {
    this.#subjectToken = options.subjectToken;
    this.#subjectTokenType = options.subjectTokenType;
    this.#actorToken = options.actorToken;
    this.#actorTokenType = options.actorTokenType;
    this.#requestedTokenType = options.requestedTokenType;
    this.#resource = options.resource;
    this.#audience = options.audience;
    this.#scope = options.scope;
    this.tokenEndpoint = options.tokenEndpoint;
    this.#clientInformation = options.clientId
      ? {
          client_id: options.clientId,
          ...(options.clientSecret !== undefined
            ? { client_secret: options.clientSecret }
            : {}),
        }
      : undefined;
    this.#authMethod = options.tokenEndpointAuthMethod;
    this.#customClientAuth = options.addClientAuthentication;
    this.#additionalParams = options.additionalParams;
    this.clientMetadata = {
      grant_types: [TOKEN_EXCHANGE_GRANT_TYPE],
      ...(options.tokenEndpointAuthMethod
        ? { token_endpoint_auth_method: options.tokenEndpointAuthMethod }
        : {}),
      ...(options.clientName ? { client_name: options.clientName } : {}),
      ...(options.scope ? { scope: options.scope } : {}),
    };
  }

  clientInformation(): OAuthClientInformation | undefined {
    return this.#clientInformation;
  }

  tokens(): OAuthTokens | undefined {
    return this.#tokens;
  }

  saveTokens(tokens: OAuthTokens): void {
    this.#tokens = tokens;
  }

  redirectToAuthorization(): never {
    throw new OAuthError(
      "unsupported_grant_type",
      "TokenExchangeProvider does not support interactive authorization redirects",
    );
  }

  saveCodeVerifier(): void {
    // Not used for token-exchange grant.
  }

  codeVerifier(): string {
    return "";
  }

  invalidateCredentials(
    scope: "all" | "client" | "tokens" | "verifier",
  ): void {
    if (scope === "all" || scope === "tokens") {
      this.#tokens = undefined;
    }
  }

  async prepareTokenRequest(scope?: string): Promise<URLSearchParams> {
    const subjectToken =
      typeof this.#subjectToken === "function"
        ? await this.#subjectToken()
        : this.#subjectToken;
    const params = new URLSearchParams({
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: subjectToken,
      subject_token_type: this.#subjectTokenType,
    });
    if (this.#actorToken !== undefined) {
      const actorToken =
        typeof this.#actorToken === "function"
          ? await this.#actorToken()
          : this.#actorToken;
      params.set("actor_token", actorToken);
      if (this.#actorTokenType) {
        params.set("actor_token_type", this.#actorTokenType);
      }
    }
    if (this.#requestedTokenType) {
      params.set("requested_token_type", this.#requestedTokenType);
    }
    if (this.#resource !== undefined) {
      params.set("resource", String(this.#resource));
    }
    if (this.#audience) {
      params.set("audience", this.#audience);
    }
    const effectiveScope = scope ?? this.#scope;
    if (effectiveScope) {
      params.set("scope", effectiveScope);
    }
    if (this.#additionalParams) {
      for (const [k, v] of Object.entries(this.#additionalParams)) {
        params.set(k, v);
      }
    }
    return params;
  }

  async addClientAuthentication(
    headers: Headers,
    params: URLSearchParams,
    url: string | URL,
    metadata?: OAuthMetadata,
  ): Promise<void> {
    if (this.#customClientAuth) {
      await this.#customClientAuth(headers, params, url, metadata);
      return;
    }
    if (this.#clientInformation) {
      applyBasicOrPostClientAuth(
        headers,
        params,
        this.#clientInformation,
        this.#authMethod,
      );
    }
  }
}
