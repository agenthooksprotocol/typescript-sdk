export { hooks } from "./hooks.js";
export type { ServerHandlers, ServerInterceptHandlers, ServerObserveHandlers, ServerReply,
  ConfigurationContext, ConfigurationHandler, InterceptContext, ObservationContext, AnyObservationContext } from "./types.js";
export { attachments, UploadError } from "./attachments.js";
export type { Upload } from "./attachments.js";
export type {
  ContentReference,
  ContentUploadReceipt,
  Event,
  InterceptRequest,
  ObserveNotification,
  CapabilitiesRequest,
  Effect,
} from "../draft/types.js";



export { effectNames, supports } from "../draft/public.js";
export type { EffectName } from "../draft/types.js";

export { effect } from "./effect.js";
export {
  getOAuthProtectedResourceMetadataUrl,
  formatWWWAuthenticate,
  protectedResourceMetadataHandler,
  requireBearerAuth,
} from "./auth.js";
export type {
  AuthInfo,
  OAuthTokenVerifier,
  WWWAuthenticateParams,
  RequireBearerAuthOptions,
} from "./auth.js";

// Shared declarations for explicit client configuration and backend defaults.
export { content, duration, events, subscription } from "../draft/public.js";
export type { Configuration, Duration, FailurePolicy, Subscription, SubscriptionEvent, InterceptEvent, ObserveEvent, InterceptOptions, ObserveOptions } from "../draft/types.js";
