import { raceAbort } from "../abort.js";
import { refreshAuthorization, resourceIdentifier, type RefreshAuthorizationOptions } from "./client.js";
import { OAuthError, type OAuthTokens } from "./types.js";

export interface StartRefreshOptions extends Omit<RefreshAuthorizationOptions, "refreshToken" | "signal"> {
  /** Already leased grant. Bindings, when present, must match exactly. */
  grant: {
    refreshToken: string;
    issuer?: string;
    resource?: string;
    clientId?: string;
  };
  /** Absolute deadline in Unix milliseconds for both exchange and publication. */
  deadline: number;
  /** Atomically check the lease, signal and deadline at commit. Return false if stale. */
  publish(tokens: OAuthTokens, signal: AbortSignal): boolean | Promise<boolean>;
}

export interface RefreshTask {
  /** Wait only for publication. Reload the current grant from the host store. */
  wait(signal?: AbortSignal): Promise<void>;
  shutdown(): void;
}

/** Retain this task in the host session, outside any individual request. */
export function startRefresh(
  issuerUrl: string | URL,
  { grant, deadline, publish, fetchFn = fetch, ...options }: StartRefreshOptions,
): RefreshTask {
  const owner = new AbortController();
  const { signal } = owner;
  const remaining = deadline - Date.now();
  if (!Number.isFinite(remaining) || remaining > 2_147_483_647) {
    throw new RangeError("Refresh deadline must be within the timer range");
  }
  const expire = () => owner.abort(new DOMException("Refresh deadline expired", "TimeoutError"));
  const timer = setTimeout(expire, Math.max(0, remaining));
  function checkActive(): void {
    if (Date.now() >= deadline) expire();
    signal.throwIfAborted();
  }

  async function run(): Promise<void> {
    checkActive();
    const issuer = options.metadata?.issuer ?? String(issuerUrl);
    const resource = options.resource === undefined ? undefined : resourceIdentifier(options.resource);
    if (
      (grant.clientId && grant.clientId !== options.clientInformation.client_id) ||
      (grant.issuer !== undefined && grant.issuer !== issuer) ||
      (grant.resource !== undefined && grant.resource !== resource)
    ) {
      throw new OAuthError("invalid_grant", "Refresh grant binding mismatch");
    }
    const replacement = await refreshAuthorization(issuerUrl, {
      ...options,
      resource,
      refreshToken: grant.refreshToken,
      signal,
      fetchFn(input, init) {
        checkActive();
        return fetchFn(input, init);
      },
    });
    checkActive();
    const committed = await publish(replacement, signal);
    checkActive();
    if (!committed) throw new OAuthError("invalid_grant", "Refresh lease superseded");
  }

  // Settle even if a custom fetch or publisher ignores cancellation. Observe
  // rejection when the last waiter leaves, while preserving it for late waiters.
  const completion = raceAbort(run(), signal);
  const cleanup = () => clearTimeout(timer);
  void completion.then(cleanup, cleanup);
  return {
    wait: (waiter) => waiter ? raceAbort(completion, waiter) : completion,
    shutdown: () => owner.abort(),
  };
}
