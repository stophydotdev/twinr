import type { Browser, ErrorCode, Os } from "./native";

/** Why a session failed to build or a request failed; `code` names the `twinr::Error` variant. */
export declare abstract class TwinrError extends Error {
  readonly code: TwinrErrorCode;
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
  | ProxyRefusedError
  | ProxyFailedError
  | PrivateAddressError
  | IoError
  | ConnectTimeoutError
  | TimeoutError
  | HeaderTimeoutError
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
  | CheckpointError;

/** The `twinr::Error` variant an error carries, one per error class. */
export type TwinrErrorCode = ErrorCode;

/** The persona file is not persona JSON. */
export declare class PersonaJsonError extends TwinrError {
  readonly code: "PersonaJson";
}
/** The persona contradicts itself. */
export declare class InvalidPersonaError extends TwinrError {
  readonly code: "InvalidPersona";
}
/** No browser was chosen. */
export declare class NoBrowserError extends TwinrError {
  readonly code: "NoBrowser";
}
/** A browser was chosen without an operating system. */
export declare class NoOsError extends TwinrError {
  readonly code: "NoOs";
}
/** twinr bundles no profile for this browser version on this operating system. */
export declare class NoProfileError extends TwinrError {
  readonly code: "NoProfile";
  readonly browser: Browser;
  readonly os: Os;
  readonly version: number;
  readonly oldest: number;
  readonly newest: number;
}
/**
 * A `userAgent` picks no bundled persona. `reason` says why: `unknown-browser`, `mobile`,
 * `derived` (a browser built on a bundled one, such as Edge, Opera or HeadlessChrome, named by
 * `product` and `base`), `unknown-os`, `differs` (the persona of that release sends `expected`) or
 * `hints` (the client hints contradict it).
 */
export declare class UserAgentError extends TwinrError {
  readonly code: "UserAgent";
  readonly reason: "unknown-browser" | "mobile" | "derived" | "unknown-os" | "differs" | "hints";
  readonly product?: string;
  readonly base?: Browser;
  readonly persona?: string;
  readonly expected?: string;
}
/** A locale is not a language tag such as `en-US` or `de`. */
export declare class InvalidLocaleError extends TwinrError {
  readonly code: "InvalidLocale";
}
/** Two settings contradict each other or the persona. */
export declare class ConflictError extends TwinrError {
  readonly code: "Conflict";
}
/** The TLS connector could not be built, or a handshake failed. */
export declare class TlsError extends TwinrError {
  readonly code: "Tls";
}
/** A URL did not parse, or has no host. */
export declare class InvalidUrlError extends TwinrError {
  readonly code: "InvalidUrl";
}
/** Neither an `https` nor an `http` URL. */
export declare class UnsupportedSchemeError extends TwinrError {
  readonly code: "UnsupportedScheme";
}
/** The proxy URL is not an `http://`, `socks5://` or `socks5h://` proxy twinr can use. */
export declare class InvalidProxyError extends TwinrError {
  readonly code: "InvalidProxy";
}
/**
 * The proxy refused the tunnel: an HTTP proxy's `CONNECT` status, or a SOCKS5 reply code (1 to 8),
 * with `407` when a SOCKS5 proxy refused the username and password.
 */
export declare class ProxyRefusedError extends TwinrError {
  readonly code: "ProxyRefused";
  readonly status: number;
}
/** The proxy closed or broke the `CONNECT` or SOCKS5 exchange before a tunnel opened. */
export declare class ProxyFailedError extends TwinrError {
  readonly code: "ProxyFailed";
}
/** The host is not a public address, and the session refuses those unless built with `allowPrivateAddresses`. */
export declare class PrivateAddressError extends TwinrError {
  readonly code: "PrivateAddress";
  /** The host refused, as the URL names it. */
  readonly host: string;
  /** The origin whose redirect led there, or `null` for the URL the request named. */
  readonly via: string | null;
}
/** Connecting failed. */
export declare class IoError extends TwinrError {
  readonly code: "Io";
}
/** TCP, the proxy's `CONNECT` and the TLS handshake took longer than the connect timeout. */
export declare class ConnectTimeoutError extends TwinrError {
  readonly code: "ConnectTimeout";
  /** The `host:port` being dialed. */
  readonly origin: string;
}
/** The request, its redirects and its body took longer than the session's timeout. */
export declare class TimeoutError extends TwinrError {
  readonly code: "Timeout";
}
export declare class HeaderTimeoutError extends TwinrError {
  readonly code: "HeaderTimeout";
}
export declare class BodyBudgetExceededError extends TwinrError {
  readonly code: "BodyBudgetExceeded";
  readonly limit: number;
  readonly requested: number;
  readonly available: number;
}
/** The session's limiter had no free slot for the site before the timeout. */
export declare class OverloadedError extends TwinrError {
  readonly code: "Overloaded";
  readonly site: string;
  readonly lane: string;
}
/** A response body grew past the session's limit. */
export declare class BodyTooLargeError extends TwinrError {
  readonly code: "BodyTooLarge";
  /** The limit in bytes. */
  readonly limit: number;
}
/** The origin speaks only HTTP/1.1, and the persona has no HTTP/1.1 capture. */
export declare class Http1Error extends TwinrError {
  readonly code: "Http1";
  /** The `host:port` that chose it. */
  readonly origin: string;
  /** The persona's name. */
  readonly persona: string;
}
/** The HTTP/1.1 connection failed, or its response broke HTTP/1.1. */
export declare class H1Error extends TwinrError {
  readonly code: "H1";
}
/** The HTTP/2 connection or stream failed. */
export declare class H2Error extends TwinrError {
  readonly code: "H2";
}
/** The server redirected more times than the session allows. */
export declare class TooManyRedirectsError extends TwinrError {
  readonly code: "TooManyRedirects";
  readonly limit: number;
}
/** A response body did not decode with the content coding it declared. */
export declare class DecodeError extends TwinrError {
  readonly code: "Decode";
  /** The content coding, such as `gzip`. */
  readonly coding: string;
  /** What the decoder reported. */
  readonly reason: string;
}
/** A request header twinr sets itself, or one HTTP/2 cannot carry. */
export declare class InvalidHeaderError extends TwinrError {
  readonly code: "InvalidHeader";
}
/** A cookie could not be imported. */
export declare class CookieError extends TwinrError {
  readonly code: "Cookie";
}
/** A crawl checkpoint is not one this version of twinr wrote. */
export declare class CheckpointError extends TwinrError {
  readonly code: "Checkpoint";
}
