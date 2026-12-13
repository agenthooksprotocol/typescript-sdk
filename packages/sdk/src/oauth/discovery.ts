/**
 * OAuth discovery and WWW-Authenticate challenge parsing:
 * - RFC 9728 Protected Resource Metadata
 * - RFC 8414 Authorization Server Metadata + OpenID Connect Discovery fallback
 * - RFC 6750 / RFC 9728 Bearer WWW-Authenticate parsing
 */

import {
  OAuthError,
  type FetchLike,
  type OAuthMetadata,
  type OAuthProtectedResourceMetadata,
  type WWWAuthenticateChallenge,
} from "./types.js";

function isPrivateIpv4(a: number, b: number): boolean {
  // 0.0.0.0/8 (unspecified), 10.0.0.0/8 (RFC 1918), 127.0.0.0/8 (loopback)
  if (a === 0 || a === 10 || a === 127) return true;
  // 100.64.0.0/10 (RFC 6598 CGNAT)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 169.254.0.0/16 (link-local / cloud metadata 169.254.169.254)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (RFC 1918)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.168.0.0/16 (RFC 1918)
  if (a === 192 && b === 168) return true;
  return false;
}

function parseIpv4(host: string): [number, number, number, number] | undefined {
  const parts = host.split(".");
  if (parts.length !== 4) return undefined;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return undefined;
    const n = Number(part);
    if (n < 0 || n > 255) return undefined;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function parseIpv6Groups(raw: string): number[] | undefined {
  if (!raw.includes(":")) return undefined;
  // Strip zone index if present (e.g. fe80::1%eth0)
  const zoneIdx = raw.indexOf("%");
  const addr = zoneIdx >= 0 ? raw.slice(0, zoneIdx) : raw;

  const halves = addr.split("::");
  if (halves.length > 2) return undefined;

  const parseSide = (side: string): number[] | undefined => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (tok.includes(".")) {
        // Embedded IPv4 must be the final token
        if (i !== tokens.length - 1) return undefined;
        const ipv4 = parseIpv4(tok);
        if (!ipv4) return undefined;
        out.push((ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return undefined;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseSide(halves[0]!);
  if (!left) return undefined;

  if (halves.length === 1) {
    return left.length === 8 ? left : undefined;
  }

  const right = parseSide(halves[1]!);
  if (!right) return undefined;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return undefined;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * Returns `true` if `hostname` refers to a loopback, RFC 1918 private,
 * link-local / cloud metadata (`169.254.169.254`), or private IPv6 address.
 */
export function isPrivateHost(hostname: string): boolean {
  let host = hostname.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  while (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  if (!host) return true;

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "metadata.google.internal" ||
    host === "metadata.goog"
  ) {
    return true;
  }

  const ipv4 = parseIpv4(host);
  if (ipv4) {
    return isPrivateIpv4(ipv4[0], ipv4[1]);
  }

  const ipv6 = parseIpv6Groups(host);
  if (ipv6) {
    const allZero = ipv6.every((g) => g === 0);
    if (allZero) return true; // ::
    const isLoopback =
      ipv6[0] === 0 &&
      ipv6[1] === 0 &&
      ipv6[2] === 0 &&
      ipv6[3] === 0 &&
      ipv6[4] === 0 &&
      ipv6[5] === 0 &&
      ipv6[6] === 0 &&
      ipv6[7] === 1;
    if (isLoopback) return true; // ::1
    if ((ipv6[0]! & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
    if ((ipv6[0]! & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local

    // IPv4-mapped (::ffff:0:0/96) or IPv4-compatible (::/96)
    const zeroPrefix =
      ipv6[0] === 0 &&
      ipv6[1] === 0 &&
      ipv6[2] === 0 &&
      ipv6[3] === 0 &&
      ipv6[4] === 0;
    if (zeroPrefix && (ipv6[5] === 0xffff || ipv6[5] === 0)) {
      const a = (ipv6[6]! >> 8) & 0xff;
      const b = ipv6[6]! & 0xff;
      return isPrivateIpv4(a, b);
    }
  }

  return false;
}

export interface SafeUrlOptions {
  /** Allow HTTP and private/loopback/link-local addresses (default: `false`). */
  allowPrivateAddresses?: boolean | undefined;
}

/**
 * Validate that an OAuth discovery, registration, or token endpoint URL is safe
 * to fetch (prevents SSRF against loopback, RFC 1918, and cloud metadata IPs).
 *
 * By default (`allowPrivateAddresses: false`), requires `https:` and rejects
 * loopback, RFC 1918, link-local / cloud metadata (`169.254.169.254`), `::1`,
 * `fc00::/7`, `fe80::/10`, and `localhost`.
 */
export function assertSafeUrl(
  url: string | URL,
  opts?: SafeUrlOptions,
): URL {
  const parsed = typeof url === "string" ? new URL(url) : url;
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new OAuthError(
      "invalid_request",
      `Unsupported OAuth URL scheme: ${parsed.protocol}`,
    );
  }
  if (opts?.allowPrivateAddresses) {
    return parsed;
  }
  if (parsed.protocol !== "https:") {
    throw new OAuthError(
      "invalid_request",
      `OAuth endpoint must use HTTPS (got ${parsed.href}); pass allowPrivateAddresses: true for local development`,
    );
  }
  if (isPrivateHost(parsed.hostname)) {
    throw new OAuthError(
      "invalid_request",
      `OAuth endpoint host "${parsed.hostname}" is a private or loopback address; pass allowPrivateAddresses: true to allow`,
    );
  }
  return parsed;
}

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
  /** Allow HTTP and private/loopback/link-local addresses (default: `false`). */
  allowPrivateAddresses?: boolean | undefined;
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
    assertSafeUrl(url, { allowPrivateAddresses: opts?.allowPrivateAddresses });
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
  protocolVersion?: string | undefined;
  /** Allow HTTP and private/loopback/link-local addresses (default: `false`). */
  allowPrivateAddresses?: boolean | undefined;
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
  opts?: DiscoverAuthorizationServerOptions,
  fetchFn: FetchLike = fetch,
): Promise<OAuthMetadata | undefined> {
  const parsed = assertSafeUrl(issuerUrl, {
    allowPrivateAddresses: opts?.allowPrivateAddresses,
  });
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
    assertSafeUrl(url, { allowPrivateAddresses: opts?.allowPrivateAddresses });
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
    if ("authorization_response_iss_parameter_supported" in data &&
        typeof data.authorization_response_iss_parameter_supported !== "boolean") {
      throw new Error("Invalid authorization_response_iss_parameter_supported");
    }
    return data as OAuthMetadata;
  }

  return undefined;
}
