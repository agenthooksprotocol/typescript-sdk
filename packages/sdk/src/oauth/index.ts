/**
 * MCP-aligned OAuth 2.1 client and server primitives for Agent Hooks Protocol.
 */

export {
  OAuthError,
  TokenEndpointError,
  UnauthorizedError,
} from "./types.js";
export type {
  OAuthTokens,
  OAuthClientMetadata,
  OAuthClientInformation,
  OAuthClientInformationFull,
  OAuthProtectedResourceMetadata,
  OAuthMetadata,
  AuthResult,
  FetchLike,
  WWWAuthenticateChallenge,
  OAuthClientProvider,
} from "./types.js";

export { startRefresh } from "./refresh.js";
export type { StartRefreshOptions, RefreshTask } from "./refresh.js";

export {
  generateCodeVerifier,
  calculateCodeChallenge,
  generatePKCEChallenge,
} from "./pkce.js";

export {
  isPrivateHost,
  assertSafeUrl,
  parseWWWAuthenticate,
  extractResourceMetadataUrl,
  discoverOAuthProtectedResourceMetadata,
  discoverAuthorizationServerMetadata,
} from "./discovery.js";
export type {
  SafeUrlOptions,
  DiscoverProtectedResourceOptions,
  DiscoverAuthorizationServerOptions,
} from "./discovery.js";

export {
  auth,
  registerClient,
  startAuthorization,
  exchangeAuthorization,
  refreshAuthorization,
  fetchToken,
} from "./client.js";
export type {
  AuthOptions,
  RegisterClientOptions,
  StartAuthorizationOptions,
  ExchangeAuthorizationOptions,
  RefreshAuthorizationOptions,
  FetchTokenOptions,
} from "./client.js";

export {
  JWT_BEARER_CLIENT_ASSERTION_TYPE,
  JWT_BEARER_GRANT_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
  TOKEN_TYPE_ACCESS_TOKEN,
  TOKEN_TYPE_REFRESH_TOKEN,
  TOKEN_TYPE_ID_TOKEN,
  TOKEN_TYPE_JWT,
  TOKEN_TYPE_ID_JAG,
  ClientCredentialsProvider,
  PrivateKeyJwtProvider,
  JwtBearerProvider,
  TokenExchangeProvider,
  InMemoryOAuthClientProvider,
} from "./providers.js";
export type {
  ClientCredentialsProviderOptions,
  PrivateKeyJwtAlgorithm,
  ClientAuthenticationContext,
  PrivateKeyJwtProviderOptions,
  JwtBearerProviderOptions,
  TokenExchangeProviderOptions,
  InMemoryOAuthClientProviderOptions,
} from "./providers.js";

export {
  getOAuthProtectedResourceMetadataUrl,
  formatWWWAuthenticate,
  protectedResourceMetadataHandler,
  requireBearerAuth,
} from "../server/auth.js";
export type {
  AuthInfo,
  OAuthTokenVerifier,
  WWWAuthenticateParams,
  RequireBearerAuthOptions,
} from "../server/auth.js";
