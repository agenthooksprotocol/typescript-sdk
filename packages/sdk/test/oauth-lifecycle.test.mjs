import assert from "node:assert/strict";
import test from "node:test";
import {
  auth,
  ClientCredentialsProvider,
  discoverAuthorizationServerMetadata,
  fetchToken,
  InMemoryOAuthClientProvider,
  OAuthError,
  refreshAuthorization,
  startRefresh,
  TokenEndpointError,
} from "agenthooksprotocol/oauth";

const issuer = "https://issuer.example.com";
const resource = "https://hooks.example.com:443";
const clientInformation = { client_id: "https://client.example.com/id", client_secret: "secret" };
const metadata = {
  issuer,
  authorization_endpoint: `${issuer}/authorize`,
  token_endpoint: `${issuer}/token`,
  authorization_response_iss_parameter_supported: false,
  client_id_metadata_document_supported: true,
  code_challenge_methods_supported: ["plain"],
};
const tokens = { access_token: "new", token_type: "Bearer", refresh_token: "rotated" };

function discovery(url) {
  if (url.pathname.includes("oauth-protected-resource")) {
    return Response.json({ resource: "https://hooks.example.com/", authorization_servers: [issuer] });
  }
  return Response.json(metadata);
}

function browserProvider(tokens) {
  return new InMemoryOAuthClientProvider({
    redirectUrl: "http://localhost/callback",
    clientMetadata: {}, clientInformation, tokens,
  });
}

test("discovery retains RFC 9207 false and only browser authorization requires advertised S256", async () => {
  const selected = await discoverAuthorizationServerMetadata(issuer, {}, discovery);
  assert.equal(selected.authorization_response_iss_parameter_supported, false);
  const serverUrl = `${resource}#ignored`;
  await assert.rejects(auth(browserProvider(), { serverUrl, fetchFn: discovery }), /S256/);
  const provider = new ClientCredentialsProvider({
    clientId: clientInformation.client_id, clientSecret: clientInformation.client_secret,
  });
  const fetchFn = async (url, init) => {
    if (url.href !== metadata.token_endpoint) return discovery(url);
    assert.equal(new URLSearchParams(init.body).get("resource"), resource);
    assert.match(init.headers.get("Authorization"), /^Basic /);
    return Response.json(tokens);
  };
  assert.equal(await auth(provider, { serverUrl, fetchFn }), "AUTHORIZED");
  assert.equal(await auth(browserProvider(tokens), { serverUrl, fetchFn }), "AUTHORIZED");
  await assert.rejects(auth(provider, { serverUrl: `${resource} `, fetchFn }), /Invalid resource/);
});

test("browser authorization and exchange use the same exact audience and confidential URL ID", async () => {
  const provider = browserProvider();
  const serverUrl = "https://hooks.example.com#fragment";
  const fetchFn = async (url, init) => {
    if (url.pathname.includes("oauth-protected-resource")) return discovery(url);
    if (url.href !== metadata.token_endpoint) {
      return Response.json({ ...metadata, code_challenge_methods_supported: ["S256"] });
    }
    assert.equal(new URLSearchParams(init.body).get("resource"), "https://hooks.example.com");
    assert.equal(atob(init.headers.get("Authorization").slice(6)),
      `${encodeURIComponent(clientInformation.client_id)}:secret`);
    return Response.json(tokens);
  };
  assert.equal(await auth(provider, { serverUrl, fetchFn }), "REDIRECT");
  const params = provider.lastAuthorizationUrl.searchParams;
  assert.equal(params.get("client_id"), clientInformation.client_id);
  assert.equal(params.get("resource"), "https://hooks.example.com");
  assert.equal(await auth(provider, { serverUrl, fetchFn, authorizationCode: "code" }), "AUTHORIZED");
});

test("token failures classify explicit rejections, preserve Retry-After and omit descriptions", async () => {
  const date = "Wed, 21 Oct 2015 07:28:00 GMT";
  for (const [status, code, retryable] of [
    [400, "invalid_grant", false], [400, "vendor_code", true], [400, undefined, true],
    [408, "invalid_client", true], [429, "invalid_grant", true], [503, "invalid_scope", true],
  ]) {
    const fetchFn = async () => new Response(code
      ? JSON.stringify({ error: code, error_description: "sensitive" }) : "sensitive", {
      status, headers: { "Retry-After": date },
    });
    await assert.rejects(refreshAuthorization(issuer, {
      clientInformation, refreshToken: "old", fetchFn,
    }), (error) => {
      assert.ok(error instanceof TokenEndpointError && error instanceof OAuthError);
      assert.equal(error.status, status);
      assert.equal(error.retryAfter, date);
      assert.equal(error.oauthError, code);
      assert.equal(error.refresh, true);
      assert.equal(error.retryable, retryable);
      assert.doesNotMatch(`${error}${JSON.stringify(error)}`, /sensitive/);
      return true;
    });
  }
  await assert.rejects(fetchToken(issuer, {
    params: new URLSearchParams({ grant_type: "client_credentials" }),
    fetchFn: async () => Response.json({ error: "invalid_client" }, { status: 401 }),
  }), { refresh: false, retryable: false });
});

test("auth propagates transient refresh failures without clearing credentials or redirecting", async () => {
  const provider = browserProvider(tokens);
  for (const fail of [
    () => Response.json({ error: "invalid_grant" }, { status: 429, headers: { "Retry-After": "30" } }),
    () => { throw new TypeError("offline"); },
  ]) {
    const fetchFn = async (url) => url.href === metadata.token_endpoint ? fail() : discovery(url);
    await assert.rejects(auth(provider, { serverUrl: resource, fetchFn }),
      (error) => error.retryAfter === "30" || error.message === "offline");
    assert.equal(provider.tokens(), tokens);
    assert.equal(provider.lastAuthorizationUrl, undefined);
  }
});

function begin(options) {
  return startRefresh(issuer, {
    grant: { issuer, resource, clientId: clientInformation.client_id, refreshToken: "old" },
    metadata, resource, clientInformation, deadline: Date.now() + 30_000,
    fetchFn: async () => Response.json(tokens),
    ...options,
  });
}

test("one host refresh survives waiter cancellation and publishes once without returning tokens", async () => {
  const saved = [];
  const task = begin({ publish: (next) => { saved.push(next); return true; } });
  const waiter = new AbortController();
  const abandoned = task.wait(waiter.signal);
  waiter.abort();
  await assert.rejects(abandoned, { name: "AbortError" });
  assert.equal(await task.wait(), undefined);
  assert.equal(await task.wait(), undefined);
  assert.deepEqual(saved, [tokens]);
});

test("a newer login fences out stale publication", async () => {
  let active = "leased";
  const task = begin({ publish(next) {
    if (active !== "leased") return false;
    active = next.refresh_token;
    return true;
  } });
  active = "new login";
  await assert.rejects(task.wait(), /lease superseded/);
  assert.equal(active, "new login");
});

test("expired or mismatched leases never exchange tokens", async () => {
  const fetchFn = async () => assert.fail("unexpected token request");
  await assert.rejects(begin({ deadline: Date.now(), fetchFn }).wait(), { name: "TimeoutError" });
  for (const grant of [
    { issuer: "other" },
    { resource: `${resource}/` },
    { clientId: `${clientInformation.client_id}/` },
  ]) {
    await assert.rejects(begin({ grant: { ...grant, refreshToken: "old" }, fetchFn }).wait(), /binding mismatch/);
  }
});

test("shutdown aborts an outstanding publisher and releases waiters", async () => {
  let started;
  const publishing = new Promise((resolve) => { started = resolve; });
  const task = begin({ publish: (_, signal) => {
    started(signal);
    return new Promise(() => {});
  } });
  const signal = await publishing;
  task.shutdown();
  await assert.rejects(task.wait(), { name: "AbortError" });
  assert.equal(signal.aborted, true);
});

test("the deadline releases waiters even when custom fetch ignores the abort", async () => {
  const task = begin({
    deadline: Date.now() + 50,
    fetchFn: () => new Promise(() => {}),
    publish: () => assert.fail("unexpected publication"),
  });
  await assert.rejects(task.wait(), { name: "TimeoutError" });
});
