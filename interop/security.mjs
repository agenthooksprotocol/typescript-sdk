// @ts-check
import { sdkClient } from "./common.mjs";
const { Hooks, BackendTransport, capabilityCount, resolveBearerToken } = sdkClient;
import { createRequire } from "node:module";
const _require = createRequire(new URL("../packages/sdk/package.json", import.meta.url));
const { fetchToken } = await import(_require.resolve("agenthooksprotocol/oauth"));
import { createHmac, timingSafeEqual } from "node:crypto";
import { Readable } from "node:stream";
import { readFileSync } from "node:fs";
import { request as http } from "node:http";
import { request as https } from "node:https";
/** Test-only network adapter. TLS identity is bound to exact event destinations;
 * upload and OAuth traffic retain their separate SDK/default bindings.
 * @param {{mode: string, caFile?: string, certFile?: string, keyFile?: string}} config
 * @param {string | string[]} [eventEndpoints]
 * @returns {typeof globalThis.fetch}
 */
export function fixtureFetch(config, eventEndpoints = []) {
  const endpoints = new Set(
    Array.isArray(eventEndpoints) ? eventEndpoints : [eventEndpoints],
  );
  return async (input, init = {}) => {
    const url = input instanceof Request ? input.url : String(input);
    if (config.mode !== "mtls" || !endpoints.has(url))
      return fetch(input, init);
    if (!config.caFile || !config.certFile || !config.keyFile)
      throw Error("Missing TLS fixture identity");
    if (input instanceof Request)
      throw Error("Fixture TLS adapter expects SDK URL and init");
    if (
      init.body !== undefined &&
      typeof init.body !== "string" &&
      !(init.body instanceof Uint8Array)
    )
      throw Error("Unsupported fixture request body");
    const tls = {
      ca: readFileSync(config.caFile),
      cert: readFileSync(config.certFile),
      key: readFileSync(config.keyFile),
    };
    return new Promise((resolve, reject) => {
      const req = https(
        url,
        {
          method: init.method,
          headers: Object.fromEntries(new Headers(init.headers)),
          ...tls,
          ...(init.signal ? { signal: init.signal } : {}),
        },
        (response) => {
          const headers = new Headers();
          for (let i = 0; i < response.rawHeaders.length; i += 2)
            headers.append(response.rawHeaders[i], response.rawHeaders[i + 1]);
          const nullBody =
            init.method?.toUpperCase() === "HEAD" ||
            [204, 205, 304].includes(response.statusCode ?? 0);
          if (nullBody) {
            // No Web body owns this stream. Consume it so Node can finish the
            // response and release the socket; ordinary bodies stay consumer-owned.
            response.on("error", reject);
            response.resume();
          }
          resolve(
            new Response(
              nullBody
                ? null
                : /** @type {ReadableStream<Uint8Array>} */ (
                    /** @type {unknown} */ (Readable.toWeb(response))
                  ),
              {
                status: response.statusCode,
                headers,
              },
            ),
          );
        },
      );
      req.on("error", reject);
      req.end(init.body);
    });
  };
}
export function authorize(req, auth) {
  // req.headers can silently retain only the first Authorization field.
  const raw = req.rawHeaders ?? [];
  if (
    raw.filter(
      (name, index) =>
        index % 2 === 0 && name.toLowerCase() === "authorization",
    ).length > 1
  )
    return false;
  if (auth.mode === "none") return true;
  if (auth.mode === "mtls") return req.socket.authorized === true;
  const header = req.headers.authorization;
  if (typeof header !== "string" || !header.startsWith("Bearer ")) return false;
  const token = header.slice(7);
  if (auth.mode === "bearer")
    return (
      typeof auth.token === "string" &&
      auth.token.length > 0 &&
      token === auth.token
    );
  if (!["oauth", "workload"].includes(auth.mode)) return false;
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    const [h, p, s] = parts,
      header = JSON.parse(Buffer.from(h, "base64url").toString("utf8")),
      claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
    if (header.alg !== "HS256") return false;
    const key =
      auth.signingKey ?? `TEST-ONLY-ahp-interop-${auth.mode}-signing-key`;
    const expected = createHmac("sha256", key).update(`${h}.${p}`).digest(),
      supplied = Buffer.from(s, "base64url");
    const now = auth.clock ?? 1893456000;
    return (
      expected.length === supplied.length &&
      timingSafeEqual(expected, supplied) &&
      claims.iss === (auth.issuer ?? "urn:ahp:interop:local-issuer") &&
      claims.aud === (auth.audience ?? "urn:ahp:interop:local-server") &&
      claims.purpose === (auth.purpose ?? auth.mode) &&
      Number.isFinite(claims.exp) &&
      claims.exp > now &&
      (claims.nbf === undefined || claims.nbf <= now)
    );
  } catch {
    return false;
  }
}
/** Compose fixture credential sources as ClientAuthOptions for Hooks. */
export function fixtureAuth(config) {
  let cachedOAuthToken;
  return {
    async bearerToken(context) {
      // Upload bindings never inherit event bearer/workload/OAuth credentials,
      // including an explicitly anonymous upload at the same destination.
      if (context.purpose === "upload") return undefined;
      if (config.mode === "none" || config.mode === "mtls") return undefined;
      if (config.mode === "oauth") {
        cachedOAuthToken ??= await accessToken(config);
        return cachedOAuthToken;
      }
      if (config.mode === "workload") return config.assertion;
      if (config.mode === "bearer") return config.token;
      return undefined;
    },
    resolveEnvironmentVariable(name, context) {
      if (context?.purpose !== "upload" && name === "AHP_INTEROP_TOKEN") {
        return config.token;
      }
      return process.env[name];
    },
    resolveCredentialReference(name, context) {
      if (context?.purpose !== "upload") {
        if (name === "fixture-secret") return config.clientSecret;
        if (name === "fixture-token") return config.token;
      }
      return undefined;
    },
  };
}

/** Resolve a bearer token for a direct non-Hooks fixture request (e.g. GET /capabilities). */
export async function resolveFixtureToken(authOptions, context) {
  if (context.authentication) {
    return await resolveBearerToken(context.authentication, authOptions, context);
  }
  if (typeof authOptions.bearerToken === "function") {
    return await authOptions.bearerToken(context);
  }
  return authOptions.bearerToken;
}

export async function accessToken(config) {
  if (config.mode === "oauth") {
    const origin = new URL(config.tokenEndpoint).origin;
    const params = new URLSearchParams({
      grant_type: "client_credentials",
      audience: config.audience ?? "urn:ahp:interop:local-server",
    });
    const tokens = await fetchToken(origin, {
      metadata: {
        issuer: origin,
        authorization_endpoint: origin + "/authorize",
        token_endpoint: config.tokenEndpoint,
        grant_types_supported: ["client_credentials"],
        token_endpoint_auth_methods_supported: ["client_secret_post"],
      },
      clientInformation: {
        client_id: config.clientId,
        client_secret: config.clientSecret,
      },
      params,
      resource: config.audience ?? "urn:ahp:interop:local-server",
      allowPrivateAddresses: true,
      fetchFn: (url, init) =>
        fetch(url, {
          ...init,
          redirect: "error",
          signal: AbortSignal.timeout(10000),
        }),
    });
    return tokens.access_token;
  }
  const authOptions = fixtureAuth(config);
  return await resolveFixtureToken(authOptions, {
    url: config.tokenEndpoint ?? "https://fixture.invalid",
    purpose: "event",
    signal: AbortSignal.timeout(10000),
  });
}
/** Raw status/duplicate-header/legacy mTLS probes and non-protocol fixture routes. */
export function sendStatus(endpoint, path, payload, auth, token) {
  return new Promise((resolve, reject) => {
    const url = new URL(path, endpoint),
      tls =
        auth.mode === "mtls"
          ? {
              ca: readFileSync(auth.caFile),
              cert: readFileSync(auth.certFile),
              key: readFileSync(auth.keyFile),
            }
          : {};
    const req = (url.protocol === "https:" ? https : http)(
      url,
      {
        method: payload === undefined ? "GET" : "POST",
        ...tls,
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
      },
      (res) => {
        let text = "";
        res.on("data", (chunk) => {
          text += chunk;
          if (text.length > 4194304) req.destroy(Error("Oversized response"));
        });
        res.on("end", () => {
          try {
            resolve({
              status: res.statusCode,
              value: text ? JSON.parse(text) : null,
            });
          } catch (e) {
            reject(e);
          }
        });
      },
    );
    req.setTimeout(15000, () => req.destroy(Error("HTTP watchdog")));
    req.on("error", reject);
    req.end(payload === undefined ? undefined : JSON.stringify(payload));
  });
}

/** Explicit controls for the security matrix's two interception boundaries.
 * Runtime dispatch retains the original fixture grants, including ordering.
 * @param {any} payload
 * @returns {import("agenthooksprotocol/client").HostCapabilities}
 */
function securityHostCapabilities(payload) {
  const flow = payload.params.capabilities?.flow;
  /** @type {import("agenthooksprotocol/client").CapabilityInjection} */
  const injection = { context: { append: true, deliverAt: /** @type {const} */ (["now", "next_turn"]) } };
  if (payload.params.event.type === "tool.before") {
    return { toolBefore: { observe: true, intercept: {
      deny: true, allow: true, ask: true, message: true, returnResult: true,
      modifyInput: "replace-and-merge", flow: { operations: ["stop"] },
      inject: injection,
    } } };
  }
  if (payload.params.event.type === "turn.finish.before") {
    return { turnFinishBefore: { observe: true, intercept: {
      message: true,
      flow: {
        operations: ["stop", "continue"],
        remainingContinuations: capabilityCount(flow?.remainingContinuations ?? 2),
        continuationCount: capabilityCount(flow?.continuationCount ?? 0),
        ...(flow?.maxContinuations === undefined ? {} : {
          maxContinuations: capabilityCount(flow.maxContinuations),
        }),
      },
      inject: injection,
    } } };
  }
  throw Error("Unsupported security fixture boundary");
}
/** Compatibility boundary bridge; the SDK owns event framing and response validation. */
export async function send(endpoint, path, payload, config, token) {
  if (["hooks/intercept", "hooks/observe"].includes(payload?.method)) {
    const observe = payload.method === "hooks/observe";
    const event = payload.params.event;
    const client = new Hooks(
      {
        protocolVersion: "draft",
        hooks: [
          {
            id: "interop.fixture",
            transport: { type: "http", url: new URL(path, endpoint).href },
            subscriptions: [
              {
                mode: observe ? "observe" : "intercept",
                events: [event.type],
                ...(!observe
                  ? { timeoutMs: 15000, failurePolicy: "fail-closed" }
                  : {}),
                content: { default: "metadata" },
              },
            ],
          },
        ],
      },
      {
        harness: event.harness,
        source: event.source,
        capabilities: securityHostCapabilities(payload),
        fetch: fixtureFetch(config, new URL(path, endpoint).href),
        auth: token
          ? { bearerToken: token }
          : fixtureAuth(config),
      },
    );
    try {
      const { type, source, ...input } = event;
      const result = await client.dispatch(type, input, {
        ...(!observe ? { capabilities: payload.params.capabilities } : {}),
        initialState: payload.params.state,
      });
      const errors = result.diagnostics;
      if (errors.length)
        throw Object.assign(Error("SDK delivery failed"), { errors });
      if (observe) return null;
      return result.acceptedResponses[0];
    } finally {
      await client.close();
    }
  }
  if (payload?.method === "hooks/capabilities") {
    const url = new URL(path, endpoint).href;
    const network = fixtureFetch(config, url);
    const provider = fixtureAuth(config);
    const transport = new BackendTransport(
      {
        id: "interop.discovery",
        transport: { type: "http", url },
        subscriptions: [],
      },
      async (target, init) => {
        const bearer = token
          ? token
          : await resolveFixtureToken(provider, { url: target, purpose: "event" });
        const headers = new Headers(init.headers);
        if (bearer)
          headers.set("authorization", `Bearer ${bearer}`);
        return network(target, { ...init, headers });
      },
    );
    try {
      return await transport.request(payload, AbortSignal.timeout(15000));
    } finally {
      await transport.close();
    }
  }
  // GET control routes and negative/raw protocol probes are not SDK boundaries.
  const response = await sendStatus(endpoint, path, payload, config, token);
  if (response.status !== 200) throw Error(`HTTP failure: ${response.status}`);
  return response.value;
}
