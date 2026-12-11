/**
 * MCP-aligned OAuth 2.1 client and server primitives for Agent Hooks Protocol.
 */

export {
  OAuthError,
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

export {
  generateCodeVerifier,
  calculateCodeChallenge,
  generatePKCEChallenge,
} from "./pkce.js";

export {
  parseWWWAuthenticate,
  extractResourceMetadataUrl,
  discoverOAuthProtectedResourceMetadata,
  discoverAuthorizationServerMetadata,
} from "./discovery.js";
export type {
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
  ClientCredentialsProvider,
  InMemoryOAuthClientProvider,
} from "./providers.js";
export type {
  ClientCredentialsProviderOptions,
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
