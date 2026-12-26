import type { Browser, ErrorCode, Os } from "./native";

/** Why a session failed to build or a request failed; `code` names the `twinr::Error` variant. */
export abstract class TwinrError extends Error {
  declare readonly code: TwinrErrorCode;

  /** @internal */
  constructor(detail: { code: ErrorCode; message: string }) {
    super(detail.message);
    Object.assign(this, detail);
    this.name = new.target.name;
  }
}

/** Every error class, narrowed by `code`. */
export type AnyTwinrError =
  | PersonaJsonError
  | InvalidPersonaError
  | NoBrowserError
  | NoOsError
  | NoProfileError
  | UserAgentError
  | InvalidLocaleError
  | ConflictError
  | TlsError
  | InvalidUrlError
  | UnsupportedSchemeError
  | InvalidProxyError
  | ProxyTlsError
  | ProxyRefusedError
  | ProxyFailedError
  | PrivateAddressError
  | NoSuchHostError
  | ResolverUnavailableError
  | IoError
  | ConnectTimeoutError
  | TimeoutError
  | HeaderTimeoutError
  | BodyIdleTimeoutError
  | CancelledError
  | BodyBudgetExceededError
  | OverloadedError
  | BodyTooLargeError
  | Http1Error
  | H1Error
  | H2Error
  | TooManyRedirectsError
  | DecodeError
  | InvalidHeaderError
  | CookieError
  | CheckpointError
  | NotCachedError
  | BlockedError
  | UploadError
  | UploadSpentError
  | NoPageError
  | NoSubresourcesError
  | CorsError
  | JsonError
  | WebSocketError;

/** The `twinr::Error` variant an error carries, one per error class. */
export type TwinrErrorCode = ErrorCode;

/** The persona file is not persona JSON. */
export class PersonaJsonError extends TwinrError {
  declare readonly code: "PersonaJson";
}
/** The persona contradicts itself. */
export class InvalidPersonaError extends TwinrError {
  declare readonly code: "InvalidPersona";
}
/** No browser was chosen. */
export class NoBrowserError extends TwinrError {
  declare readonly code: "NoBrowser";
}
/** A browser was chosen without an operating system. */
export class NoOsError extends TwinrError {
  declare readonly code: "NoOs";
}
/** twinr bundles no profile for this browser version on this operating system. */
export class NoProfileError extends TwinrError {
  declare readonly code: "NoProfile";
  declare readonly browser: Browser;
  declare readonly os: Os;
  declare readonly version: number;
  declare readonly oldest: number;
  declare readonly newest: number;
}
/**
 * A `userAgent` picks no bundled persona. `reason` says why: `unknown-browser`, `mobile`,
 * `derived` (a browser built on a bundled one, such as Edge, Opera or HeadlessChrome, named by
 * `product` and `base`), `unknown-os`, `differs` (the persona of that release sends `expected`) or
 * `hints` (the client hints contradict it).
 */
export class UserAgentError extends TwinrError {
  declare readonly code: "UserAgent";
  declare readonly reason: "unknown-browser" | "mobile" | "derived" | "unknown-os" | "differs" | "hints";
  declare readonly product?: string;
  declare readonly base?: Browser;
  declare readonly persona?: string;
  declare readonly expected?: string;
}
/** A locale is not a language tag such as `en-US` or `de`. */
export class InvalidLocaleError extends TwinrError {
  declare readonly code: "InvalidLocale";
}
/** Two settings contradict each other or the persona. */
export class ConflictError extends TwinrError {
  declare readonly code: "Conflict";
}
/** The TLS connector could not be built, or a handshake failed. */
export class TlsError extends TwinrError {
  declare readonly code: "Tls";
}
/** A URL did not parse, or has no host. */
export class InvalidUrlError extends TwinrError {
  declare readonly code: "InvalidUrl";
}
/** Neither an `https` nor an `http` URL. */
export class UnsupportedSchemeError extends TwinrError {
  declare readonly code: "UnsupportedScheme";
}
/** The proxy URL is not an `http://`, `https://`, `socks5://` or `socks5h://` proxy twinr can use. */
export class InvalidProxyError extends TwinrError {
  declare readonly code: "InvalidProxy";
}
/** TLS to the proxy failed. */
export class ProxyTlsError extends TwinrError {
  declare readonly code: "ProxyTls";
}
/**
 * The proxy refused the tunnel: an HTTP proxy's `CONNECT` status, or a SOCKS5 reply code (1 to 8),
 * with `407` when a SOCKS5 proxy refused the username and password.
 */
export class ProxyRefusedError extends TwinrError {
  declare readonly code: "ProxyRefused";
  declare readonly status: number;
}
/** The proxy closed or broke the `CONNECT` or SOCKS5 exchange before a tunnel opened. */
export class ProxyFailedError extends TwinrError {
  declare readonly code: "ProxyFailed";
}
/** The host is not a public address, and the session refuses those unless built with `allowPrivateAddresses`. */
export class PrivateAddressError extends TwinrError {
  declare readonly code: "PrivateAddress";
  /** The host refused, as the URL names it. */
  declare readonly host: string;
  /** The origin whose redirect led there, or `null` for the URL the request named. */
  declare readonly via: string | null;
}
/** DNS answered that the host does not exist or has no address; the request is not tried again. */
export class NoSuchHostError extends TwinrError {
  declare readonly code: "NoSuchHost";
  /** The host looked up, as the URL names it. */
  declare readonly host: string;
}
/** The resolver gave no answer for the host: no name server replied, or one failed. The host may exist. */
export class ResolverUnavailableError extends TwinrError {
  declare readonly code: "ResolverUnavailable";
  /** The host looked up, as the URL names it. */
  declare readonly host: string;
}
/** Connecting failed. */
export class IoError extends TwinrError {
  declare readonly code: "Io";
}
/** TCP, the proxy's `CONNECT` and the TLS handshake took longer than the connect timeout. */
export class ConnectTimeoutError extends TwinrError {
  declare readonly code: "ConnectTimeout";
  /** The `host:port` being dialed. */
  declare readonly origin: string;
}
/** The request, its redirects and its body took longer than the session's timeout. */
export class TimeoutError extends TwinrError {
  declare readonly code: "Timeout";
}
export class HeaderTimeoutError extends TwinrError {
  declare readonly code: "HeaderTimeout";
}
/** A response body went longer than its idle timeout without a byte arriving. */
export class BodyIdleTimeoutError extends TwinrError {
  declare readonly code: "BodyIdleTimeout";
}
/** A response head's callback stopped the request before its body was read. */
export class CancelledError extends TwinrError {
  declare readonly code: "Cancelled";
  declare readonly status: number;
}
export class BodyBudgetExceededError extends TwinrError {
  declare readonly code: "BodyBudgetExceeded";
  declare readonly limit: number;
  declare readonly requested: number;
  declare readonly available: number;
}
/** The session's limiter had no free slot for the site before the timeout. */
export class OverloadedError extends TwinrError {
  declare readonly code: "Overloaded";
  declare readonly site: string;
  declare readonly lane: string;
}
/** A response body grew past the session's limit. */
export class BodyTooLargeError extends TwinrError {
  declare readonly code: "BodyTooLarge";
  /** The limit in bytes. */
  declare readonly limit: number;
}
/** The origin speaks only HTTP/1.1, and the persona has no HTTP/1.1 capture. */
export class Http1Error extends TwinrError {
  declare readonly code: "Http1";
  /** The `host:port` that chose it. */
  declare readonly origin: string;
  /** The persona's name. */
  declare readonly persona: string;
}
/** The HTTP/1.1 connection failed, or its response broke HTTP/1.1. */
export class H1Error extends TwinrError {
  declare readonly code: "H1";
}
/** The HTTP/2 connection or stream failed. */
export class H2Error extends TwinrError {
  declare readonly code: "H2";
}
/** The server redirected more times than the session allows. */
export class TooManyRedirectsError extends TwinrError {
  declare readonly code: "TooManyRedirects";
  declare readonly limit: number;
}
/** A response body did not decode with the content coding it declared. */
export class DecodeError extends TwinrError {
  declare readonly code: "Decode";
  /** The content coding, such as `gzip`. */
  declare readonly coding: string;
  /** What the decoder reported. */
  declare readonly reason: string;
}
/** A request header twinr sets itself, or one HTTP/2 cannot carry. */
export class InvalidHeaderError extends TwinrError {
  declare readonly code: "InvalidHeader";
}
/** A cookie could not be imported. */
export class CookieError extends TwinrError {
  declare readonly code: "Cookie";
}
/** A crawl checkpoint is not one this version of twinr wrote. */
export class CheckpointError extends TwinrError {
  declare readonly code: "Checkpoint";
}
/** A request for what is cached alone asked for what the cache does not hold. */
export class NotCachedError extends TwinrError {
  declare readonly code: "NotCached";
}
/** The caller's interception decided the request does not go out. */
export class BlockedError extends TwinrError {
  declare readonly code: "Blocked";
}
/** Reading the source of a request body failed, or it ended before its length. */
export class UploadError extends TwinrError {
  declare readonly code: "Upload";
}
/** A redirect asked again for a body that was streamed once. */
export class UploadSpentError extends TwinrError {
  declare readonly code: "UploadSpent";
}
/** A tab was asked for a page's request with no page open. */
export class NoPageError extends TwinrError {
  declare readonly code: "NoPage";
}
/** The persona holds no capture of the requests its browser's pages make. */
export class NoSubresourcesError extends TwinrError {
  declare readonly code: "NoSubresources";
  declare readonly persona: string;
}
/** CORS keeps the answer of another origin from the page that asked. */
export class CorsError extends TwinrError {
  declare readonly code: "Cors";
  /** The origin that answered. */
  declare readonly origin: string;
  /** The status it answered with, or `null` when it was not asked. */
  declare readonly status: number | null;
  /** What CORS found wrong. */
  declare readonly reason: string;
}
/** A JSON body did not serialize. */
export class JsonError extends TwinrError {
  declare readonly code: "Json";
}
/** A WebSocket did not open, or failed. */
export class WebSocketError extends TwinrError {
  declare readonly code: "WebSocket";
}

/** The error class for each `code`; `satisfies` fails to compile when a code has none. */
export const errorClasses = {
  PersonaJson: PersonaJsonError,
  InvalidPersona: InvalidPersonaError,
  NoBrowser: NoBrowserError,
  NoOs: NoOsError,
  NoProfile: NoProfileError,
  UserAgent: UserAgentError,
  InvalidLocale: InvalidLocaleError,
  Conflict: ConflictError,
  Tls: TlsError,
  InvalidUrl: InvalidUrlError,
  UnsupportedScheme: UnsupportedSchemeError,
  InvalidProxy: InvalidProxyError,
  ProxyTls: ProxyTlsError,
  ProxyRefused: ProxyRefusedError,
  ProxyFailed: ProxyFailedError,
  PrivateAddress: PrivateAddressError,
  NoSuchHost: NoSuchHostError,
  ResolverUnavailable: ResolverUnavailableError,
  Io: IoError,
  ConnectTimeout: ConnectTimeoutError,
  Timeout: TimeoutError,
  HeaderTimeout: HeaderTimeoutError,
  BodyIdleTimeout: BodyIdleTimeoutError,
  Cancelled: CancelledError,
  BodyBudgetExceeded: BodyBudgetExceededError,
  Overloaded: OverloadedError,
  BodyTooLarge: BodyTooLargeError,
  Http1: Http1Error,
  H1: H1Error,
  H2: H2Error,
  TooManyRedirects: TooManyRedirectsError,
  Decode: DecodeError,
  InvalidHeader: InvalidHeaderError,
  Cookie: CookieError,
  Checkpoint: CheckpointError,
  NotCached: NotCachedError,
  Blocked: BlockedError,
  Upload: UploadError,
  UploadSpent: UploadSpentError,
  NoPage: NoPageError,
  NoSubresources: NoSubresourcesError,
  Cors: CorsError,
  Json: JsonError,
  WebSocket: WebSocketError,
} satisfies Record<ErrorCode, new (detail: { code: ErrorCode; message: string }) => TwinrError>;
