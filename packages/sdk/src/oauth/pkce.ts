/**
 * Native Web Crypto PKCE S256 helpers (RFC 7636).
 * Uses `globalThis.crypto` with zero external dependencies.
 */

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Generate a cryptographically random RFC 7636 code verifier (default 64 chars). */
export function generateCodeVerifier(byteLength = 48): string {
  if (!Number.isInteger(byteLength) || byteLength < 32 || byteLength > 96) {
    throw new RangeError(
      "PKCE code verifier byteLength must be an integer between 32 and 96",
    );
  }
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

/** Compute the RFC 7636 S256 code challenge for a code verifier. */
export async function calculateCodeChallenge(
  codeVerifier: string,
): Promise<string> {
  const data = new TextEncoder().encode(codeVerifier);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return toBase64Url(new Uint8Array(digest));
}

/** Generate a matched PKCE S256 `{ code_verifier, code_challenge }` pair. */
export async function generatePKCEChallenge(): Promise<{
  code_verifier: string;
  code_challenge: string;
}> {
  const code_verifier = generateCodeVerifier();
  const code_challenge = await calculateCodeChallenge(code_verifier);
  return { code_verifier, code_challenge };
}
