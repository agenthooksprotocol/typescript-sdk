/**
 * Minimal client-side authentication helpers for `Hooks` and `BackendTransport`:
 * - Portable static Bearer token resolution (`token`, `tokenEnv`, `tokenRef`)
 * - Secret resolution (`resolveEnvironmentVariable`, `resolveCredentialReference`)
 * - Direct integration with MCP-compatible `OAuthClientProvider`
 */

import type { Authentication } from "../draft/raw.js";
import type { OAuthClientProvider } from "../oauth/types.js";

export {
  auth,
  OAuthError,
  TokenEndpointError,
  UnauthorizedError,
  ClientCredentialsProvider,
  PrivateKeyJwtProvider,
  JwtBearerProvider,
  TokenExchangeProvider,
  InMemoryOAuthClientProvider,
} from "../oauth/index.js";
export type {
  AuthResult,
  OAuthClientProvider,
  OAuthTokens,
  OAuthClientMetadata,
  OAuthClientInformation,
  OAuthClientInformationFull,
  OAuthProtectedResourceMetadata,
  OAuthMetadata,
  ClientCredentialsProviderOptions,
  PrivateKeyJwtAlgorithm,
  ClientAuthenticationContext,
  PrivateKeyJwtProviderOptions,
  JwtBearerProviderOptions,
  TokenExchangeProviderOptions,
  InMemoryOAuthClientProviderOptions,
} from "../oauth/index.js";

export interface AuthContext {
  backendId?: string;
  url: string;
  purpose?: "event" | "upload";
  signal?: AbortSignal;
}

export interface SecretResolver {
  resolveEnvironmentVariable?(
    name: string,
    context?: AuthContext,
  ): string | undefined | Promise<string | undefined>;
  resolveCredentialReference?(
    reference: string,
    context?: AuthContext,
  ): string | undefined | Promise<string | undefined>;
}

export type AuthProviderResolver =
  | OAuthClientProvider
  | ((
      context: AuthContext,
    ) =>
      | OAuthClientProvider
      | undefined
      | Promise<OAuthClientProvider | undefined>);

export interface ClientAuthOptions extends SecretResolver {
  /** MCP-compatible OAuthClientProvider (single instance or per-endpoint resolver). */
  authProvider?: AuthProviderResolver;
  /** Optional static or dynamic bearer token fallback when no backend authentication is configured. */
  bearerToken?:
    | string
    | ((context: AuthContext) => string | undefined | Promise<string | undefined>);
  /** Allow HTTP and private/loopback/link-local OAuth endpoints during discovery and token exchange (default: `false`). */
  allowPrivateAddresses?: boolean | undefined;
}

/** Portable default environment variable resolver (safe in non-Node runtimes). */
export function defaultResolveEnvironmentVariable(
  name: string,
): string | undefined {
  if (typeof process === "undefined" || !process.env) return undefined;
  return process.env[name];
}

/** Validate that a bearer token is non-empty and free of whitespace/control characters. */
export function validateBearerToken(token: unknown): string {
  if (
    typeof token !== "string" ||
    token.length === 0 ||
    /[\s\x00-\x1f\x7f]/.test(token)
  ) {
    throw new Error("Invalid bearer token");
  }
  return token;
}

/**
 * Resolve a static bearer token from a backend/upload `Authentication` binding
 * (`{ type: "bearer", token | tokenEnv | tokenRef }`).
 */
export async function resolveBearerToken(
  authentication: Authentication | undefined,
  resolver: SecretResolver | undefined,
  context: AuthContext,
): Promise<string | undefined> {
  if (!authentication || authentication.type !== "bearer") return undefined;

  const record = authentication as Record<string, unknown>;
  let raw: unknown;
  if (typeof record.token === "string" && record.token.length > 0) {
    raw = record.token;
  } else if (typeof authentication.tokenEnv === "string") {
    const fn =
      resolver?.resolveEnvironmentVariable ?? defaultResolveEnvironmentVariable;
    raw = await fn(authentication.tokenEnv, context);
  } else if (typeof authentication.tokenRef === "string") {
    if (!resolver?.resolveCredentialReference) {
      throw new Error(
        `No resolveCredentialReference configured for tokenRef "${authentication.tokenRef}"`,
      );
    }
    raw = await resolver.resolveCredentialReference(
      authentication.tokenRef,
      context,
    );
  }

  return validateBearerToken(raw);
}

/** Resolve an `OAuthClientProvider` from a direct instance or per-endpoint function. */
export async function resolveOAuthProvider(
  provider: AuthProviderResolver | undefined,
  context: AuthContext,
): Promise<OAuthClientProvider | undefined> {
  if (!provider) return undefined;
  if (typeof provider === "function") {
    return await provider(context);
  }
  return provider;
}
