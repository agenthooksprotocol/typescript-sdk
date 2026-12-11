/**
 * OAuth discovery and WWW-Authenticate challenge parsing:
 * - RFC 9728 Protected Resource Metadata
 * - RFC 8414 Authorization Server Metadata + OpenID Connect Discovery fallback
 * - RFC 6750 / RFC 9728 Bearer WWW-Authenticate parsing
 */

import type {
  FetchLike,
  OAuthMetadata,
  OAuthProtectedResourceMetadata,
  WWWAuthenticateChallenge,
} from "./types.js";

/**
 * Parse the Bearer challenge from a `WWW-Authenticate` header value.
 * Handles multiple comma-separated challenges, quoted strings with escapes,
 * and unquoted token values. Returns `undefined` if no Bearer challenge is present.
 */
export function parseWWWAuthenticate(
  header: string | null | undefined,
): WWWAuthenticateChallenge | undefined {
  if (!header || typeof header !== "string") return undefined;

  // Tokenize challenges by scanning left-to-right so commas inside quoted strings
  // do not split parameters or schemes.
  const len = header.length;
  let i = 0;

  const skipWs = () => {
    while (i < len && (header[i] === " " || header[i] === "\t" || header[i] === ",")) {
      i++;
    }
  };

  const readToken = (): string => {
    const start = i;
    while (i < len && /[!#$%&'*+\-.^_`|~0-9A-Za-z]/.test(header[i]!)) {
      i++;
    }
    return header.slice(start, i);
  };

  const readQuoted = (): string => {
    // Assumes header[i] === '"'
    i++;
    let value = "";
    while (i < len) {
      const ch = header[i]!;
      if (ch === "\\" && i + 1 < len) {
        value += header[i + 1]!;
        i += 2;
      } else if (ch === '"') {
        i++;
        return value;
      } else {
        value += ch;
        i++;
      }
    }
    return value;
  };

  while (i < len) {
    skipWs();
    if (i >= len) break;

    const scheme = readToken();
    if (!scheme) {
      i++;
      continue;
    }

    const params: Record<string, string> = {};

    // Read auth-params belonging to this challenge until we hit the next scheme
    // (a token NOT followed by '=') or end of string.
    while (i < len) {
      while (i < len && (header[i] === " " || header[i] === "\t")) i++;
      if (i >= len) break;
      if (header[i] === ",") {
        i++;
        while (i < len && (header[i] === " " || header[i] === "\t")) i++;
        if (i >= len) break;
      }

      const saved = i;
      const key = readToken();
      if (!key) {
        // Unexpected character, skip it
        i++;
        continue;
      }
      while (i < len && (header[i] === " " || header[i] === "\t")) i++;
      if (header[i] !== "=") {
        // This token is the start of the next auth-scheme; rewind and break.
        i = saved;
        break;
      }
      i++; // consume '='
      while (i < len && (header[i] === " " || header[i] === "\t")) i++;
      let value = "";
      if (header[i] === '"') {
        value = readQuoted();
      } else {
        const start = i;
        while (i < len && header[i] !== "," && header[i] !== " " && header[i] !== "\t") {
          i++;
        }
        value = header.slice(start, i);
      }
      params[key.toLowerCase()] = value;
    }

    if (scheme.toLowerCase() === "bearer") {
      return {
        scheme: "Bearer",
        params,
        ...(params.error !== undefined ? { error: params.error } : {}),
        ...(params.error_description !== undefined
          ? { errorDescription: params.error_description }
          : {}),
        ...(params.resource_metadata !== undefined
          ? { resourceMetadata: params.resource_metadata }
          : {}),
        ...(params.scope !== undefined ? { scope: params.scope } : {}),
      };
    }
  }

  return undefined;
}

/**
 * Extract the `resource_metadata` URL from an HTTP response's `WWW-Authenticate`
 * header (RFC 9728 §5.1).
 */
export function extractResourceMetadataUrl(res: Response): URL | undefined {
  const challenge = parseWWWAuthenticate(res.headers.get("WWW-Authenticate"));
  if (!challenge?.resourceMetadata) return undefined;
  try {
    return new URL(challenge.resourceMetadata);
  } catch {
    return undefined;
  }
}

export interface DiscoverProtectedResourceOptions {
  resourceMetadataUrl?: string | URL | undefined;
  protocolVersion?: string | undefined;
}

/**
 * Discover OAuth 2.0 Protected Resource Metadata (RFC 9728).
 *
 * If `opts.resourceMetadataUrl` is provided, fetches that URL directly.
 * Otherwise tries the path-specific well-known URI first (when `serverUrl` has
 * a non-root path), falling back to the origin-root well-known URI.
 */
export async function discoverOAuthProtectedResourceMetadata(
  serverUrl: string | URL,
  opts?: DiscoverProtectedResourceOptions,
  fetchFn: FetchLike = fetch,
): Promise<OAuthProtectedResourceMetadata> {
  const urls: URL[] = [];
  if (opts?.resourceMetadataUrl) {
    urls.push(
      typeof opts.resourceMetadataUrl === "string"
        ? new URL(opts.resourceMetadataUrl)
        : opts.resourceMetadataUrl,
    );
  } else {
    const parsed = typeof serverUrl === "string" ? new URL(serverUrl) : serverUrl;
    const pathname = parsed.pathname.replace(/\/$/, "");
    if (pathname) {
      urls.push(new URL(`/.well-known/oauth-protected-resource${pathname}`, parsed.origin));
    }
    urls.push(new URL("/.well-known/oauth-protected-resource", parsed.origin));
  }

  let lastStatus: number | undefined;
  for (const url of urls) {
    const response = await fetchFn(url, {
      headers: { Accept: "application/json" },
    });
    if (!response.ok) {
      lastStatus = response.status;
      if (response.status >= 400 && response.status < 500) {
        continue;
      }
      throw new Error(
        `Failed to fetch protected resource metadata from ${url.href}: HTTP ${response.status}`,
      );
    }
    const data: unknown = await response.json();
    if (
      !data ||
      typeof data !== "object" ||
      Array.isArray(data) ||
      typeof (data as Record<string, unknown>).resource !== "string"
    ) {
      throw new Error(
        `Invalid protected resource metadata returned from ${url.href}`,
      );
    }
    const record = data as OAuthProtectedResourceMetadata;
    if (
      record.authorization_servers !== undefined &&
      (!Array.isArray(record.authorization_servers) ||
        !record.authorization_servers.every((s) => typeof s === "string"))
    ) {
      throw new Error(
        `Invalid authorization_servers in protected resource metadata from ${url.href}`,
      );
    }
    return record;
  }

  throw new Error(
    `Protected resource metadata not found for ${String(serverUrl)}${lastStatus ? ` (HTTP ${lastStatus})` : ""}`,
  );
}

export interface DiscoverAuthorizationServerOptions {
  protocolVersion?: string;
}

/**
 * Discover OAuth 2.0 Authorization Server Metadata using RFC 8414 and
 * OpenID Connect Discovery 1.0 fallback order (MCP 2025-11-25):
 *
 * For issuers with a path (e.g. `https://auth.example.com/tenant`):
 * 1. `/.well-known/oauth-authorization-server/tenant`
 * 2. `/.well-known/openid-configuration/tenant`
 * 3. `/tenant/.well-known/openid-configuration`
 *
 * For root issuers:
 * 1. `/.well-known/oauth-authorization-server`
 * 2. `/.well-known/openid-configuration`
 *
 * Returns `undefined` when none of the discovery endpoints exist (HTTP 4xx).
 */
export async function discoverAuthorizationServerMetadata(
  issuerUrl: string | URL,
  _opts?: DiscoverAuthorizationServerOptions,
  fetchFn: FetchLike = fetch,
): Promise<OAuthMetadata | undefined> {
  const parsed = typeof issuerUrl === "string" ? new URL(issuerUrl) : issuerUrl;
  const pathname = parsed.pathname.replace(/\/$/, "");

  const candidates: URL[] = pathname
    ? [
        new URL(`/.well-known/oauth-authorization-server${pathname}`, parsed.origin),
        new URL(`/.well-known/openid-configuration${pathname}`, parsed.origin),
        new URL(`${pathname}/.well-known/openid-configuration`, parsed.origin),
      ]
    : [
        new URL("/.well-known/oauth-authorization-server", parsed.origin),
        new URL("/.well-known/openid-configuration", parsed.origin),
      ];

  for (const url of candidates) {
    let response: Response;
    try {
      response = await fetchFn(url, {
        headers: { Accept: "application/json" },
      });
    } catch {
      continue;
    }
    if (!response.ok) {
      if (response.status >= 400 && response.status < 500) {
        continue;
      }
      throw new Error(
        `Failed to fetch authorization server metadata from ${url.href}: HTTP ${response.status}`,
      );
    }
    const data: unknown = await response.json();
    if (
      !data ||
      typeof data !== "object" ||
      Array.isArray(data) ||
      typeof (data as Record<string, unknown>).issuer !== "string" ||
      typeof (data as Record<string, unknown>).token_endpoint !== "string"
    ) {
      throw new Error(
        `Invalid authorization server metadata returned from ${url.href}`,
      );
    }
    return data as OAuthMetadata;
  }

  return undefined;
}
