/**
 * Built-in `OAuthClientProvider` implementations:
 * - `ClientCredentialsProvider`: unattended OAuth 2.0 `client_credentials` grant
 * - `InMemoryOAuthClientProvider`: simple in-memory provider for interactive flows and testing
 */

import {
  OAuthError,
  type OAuthClientInformation,
  type OAuthClientInformationFull,
  type OAuthClientMetadata,
  type OAuthClientProvider,
  type OAuthTokens,
} from "./types.js";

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
