/**
 * MCP-aligned server-side OAuth 2.1 resource server helpers:
 * - `AuthInfo` & `OAuthTokenVerifier`
 * - `getOAuthProtectedResourceMetadataUrl()` (RFC 9728 §3.1)
 * - `formatWWWAuthenticate()` (RFC 6750 / RFC 9728)
 * - `protectedResourceMetadataHandler()` (Web Fetch handler with CORS)
 * - `requireBearerAuth()` (Web Fetch bearer verification + 401/403 challenge responses)
 */

import type { OAuthProtectedResourceMetadata } from "../oauth/types.js";

export interface AuthInfo {
  token: string;
  clientId: string;
  scopes: string[];
  expiresAt?: number;
  resource?: URL;
  extra?: Record<string, unknown>;
}

export interface OAuthTokenVerifier {
  verifyAccessToken(token: string): Promise<AuthInfo>;
}

/**
 * Compute the RFC 9728 Protected Resource Metadata well-known URL for a server URL.
 *
 * - `https://example.com/` -> `https://example.com/.well-known/oauth-protected-resource`
 * - `https://example.com/hooks` -> `https://example.com/.well-known/oauth-protected-resource/hooks`
 */
export function getOAuthProtectedResourceMetadataUrl(
  serverUrl: URL | string,
): string {
  const url = typeof serverUrl === "string" ? new URL(serverUrl) : serverUrl;
  const path = url.pathname.replace(/\/$/, "");
  return `${url.origin}/.well-known/oauth-protected-resource${path}`;
}

export interface WWWAuthenticateParams {
  error?: string | undefined;
  errorDescription?: string | undefined;
  resourceMetadataUrl?: string | undefined;
  scope?: string | undefined;
}

function escapeQuoted(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

/**
 * Format a `WWW-Authenticate: Bearer ...` challenge header value.
 */
export function formatWWWAuthenticate(params: WWWAuthenticateParams): string {
  const parts: string[] = [];
  if (params.error) {
    parts.push(`error="${escapeQuoted(params.error)}"`);
  }
  if (params.errorDescription) {
    parts.push(`error_description="${escapeQuoted(params.errorDescription)}"`);
  }
  if (params.resourceMetadataUrl) {
    parts.push(`resource_metadata="${escapeQuoted(params.resourceMetadataUrl)}"`);
  }
  if (params.scope) {
    parts.push(`scope="${escapeQuoted(params.scope)}"`);
  }
  return parts.length > 0 ? `Bearer ${parts.join(", ")}` : "Bearer";
}

/**
 * Create a Web Fetch `(req: Request) => Response` handler serving RFC 9728
 * Protected Resource Metadata with permissive CORS headers.
 */
export function protectedResourceMetadataHandler(
  metadata: OAuthProtectedResourceMetadata,
): (req: Request) => Response {
  const body = JSON.stringify(metadata);
  return (req: Request): Response => {
    const method = req.method.toUpperCase();
    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, OPTIONS",
          "Access-Control-Allow-Headers": "*",
        },
      });
    }
    if (method !== "GET") {
      return new Response(JSON.stringify({ error: "method_not_allowed" }), {
        status: 405,
        headers: {
          "Content-Type": "application/json",
          Allow: "GET, OPTIONS",
          "Access-Control-Allow-Origin": "*",
        },
      });
    }
    return new Response(body, {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
      },
    });
  };
}

export interface RequireBearerAuthOptions {
  verifier: OAuthTokenVerifier;
  requiredScopes?: string[];
  resourceMetadataUrl?: string;
  expectedResource?: string | URL;
}

function normalizeResourceUrl(value: string | URL): string {
  const url = typeof value === "string" ? new URL(value) : new URL(value.href);
  url.hash = "";
  return url.href.replace(/\/$/, "");
}

function challengeResponse(
  status: 401 | 403,
  params: WWWAuthenticateParams,
): Response {
  const body: Record<string, string> = {
    error: params.error ?? (status === 403 ? "insufficient_scope" : "invalid_token"),
  };
  if (params.errorDescription) {
    body.error_description = params.errorDescription;
  }
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "WWW-Authenticate": formatWWWAuthenticate(params),
    },
  });
}

async function verifyBearerRequest(
  req: Request,
  options: RequireBearerAuthOptions,
): Promise<AuthInfo | Response> {
  const { verifier, requiredScopes, resourceMetadataUrl, expectedResource } =
    options;
  const scopeHeader = requiredScopes?.length
    ? requiredScopes.join(" ")
    : undefined;

  const authHeader = req.headers.get("authorization");
  if (!authHeader) {
    return challengeResponse(401, {
      error: "invalid_token",
      errorDescription: "Missing Authorization header",
      resourceMetadataUrl,
      scope: scopeHeader,
    });
  }

  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  if (!match?.[1]) {
    return challengeResponse(401, {
      error: "invalid_token",
      errorDescription: "Invalid Authorization header format",
      resourceMetadataUrl,
      scope: scopeHeader,
    });
  }

  const token = match[1];
  let authInfo: AuthInfo;
  try {
    authInfo = await verifier.verifyAccessToken(token);
  } catch (error) {
    return challengeResponse(401, {
      error: "invalid_token",
      errorDescription:
        error instanceof Error && error.message
          ? error.message
          : "Invalid access token",
      resourceMetadataUrl,
    });
  }

  if (
    authInfo.expiresAt !== undefined &&
    (!Number.isFinite(authInfo.expiresAt) ||
      authInfo.expiresAt <= Math.floor(Date.now() / 1000))
  ) {
    return challengeResponse(401, {
      error: "invalid_token",
      errorDescription: "Token has expired",
      resourceMetadataUrl,
    });
  }

  if (expectedResource !== undefined) {
    if (
      !authInfo.resource ||
      normalizeResourceUrl(authInfo.resource) !==
        normalizeResourceUrl(expectedResource)
    ) {
      return challengeResponse(401, {
        error: "invalid_token",
        errorDescription: "Token resource does not match expected resource",
        resourceMetadataUrl,
      });
    }
  }

  if (requiredScopes?.length) {
    const granted = new Set(authInfo.scopes);
    const missing = requiredScopes.filter((s) => !granted.has(s));
    if (missing.length > 0) {
      return challengeResponse(403, {
        error: "insufficient_scope",
        errorDescription: `Insufficient scope; required: ${requiredScopes.join(" ")}`,
        scope: requiredScopes.join(" "),
        resourceMetadataUrl,
      });
    }
  }

  return authInfo;
}

/**
 * Validate `Authorization: Bearer <token>` on incoming Web Fetch `Request`s.
 *
 * - Without `handler`: returns `(req: Request) => Promise<AuthInfo | Response>`
 *   (returning `AuthInfo` on success or a 401/403 `Response` with `WWW-Authenticate` on failure).
 * - With `handler`: returns `(req: Request) => Promise<Response>` wrapping `handler(req, auth)`.
 */
export function requireBearerAuth(
  options: RequireBearerAuthOptions,
): (req: Request) => Promise<AuthInfo | Response>;
export function requireBearerAuth(
  options: RequireBearerAuthOptions,
  handler: (req: Request, auth: AuthInfo) => Response | Promise<Response>,
): (req: Request) => Promise<Response>;
export function requireBearerAuth(
  options: RequireBearerAuthOptions,
  handler?: (req: Request, auth: AuthInfo) => Response | Promise<Response>,
): ((req: Request) => Promise<AuthInfo | Response>) | ((req: Request) => Promise<Response>) {
  if (handler) {
    return async (req: Request): Promise<Response> => {
      const result = await verifyBearerRequest(req, options);
      if (result instanceof Response) return result;
      return handler(req, result);
    };
  }
  return (req: Request) => verifyBearerRequest(req, options);
}
