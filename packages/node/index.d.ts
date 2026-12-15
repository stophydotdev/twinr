import type {
  Browser,
  ErrorCode,
  LimiterOptions,
  LimitSnapshot,
  Os,
  SessionOptions as NativeSessionOptions,
  Vendor,
  Verdict,
} from "./native";

export type { Browser, LimiterOptions, LimitSnapshot, Os, Vendor, Verdict };

/**
 * Learns how many requests each site takes at once and holds requests to it. Share one between
 * sessions with the session option `limiter`.
 */
export declare class Limiter {
  #private;
  /** Throws when `max` is not a whole number. */
  constructor(options?: LimiterOptions);
  /** The state of `host`'s site in `lane` (`""` by default), or `null` before the limiter saw it. */
  snapshot(host: string, lane?: string): LimitSnapshot | null;
}

/**
 * The client hints each origin asked for with `accept-ch`, shared by the sessions given it as
 * `hintMemory`: a new session's first request to an origin a session of the same persona heard from
 * sends them up front, as Chrome does on a later visit. It keeps at most 10,000 asks, which never
 * expire, as Chrome's do not.
 */
export declare class HintMemory {
  #private;
  constructor();
  /** How many (persona, origin) asks it holds. */
  readonly size: number;
}

/** The bundled browser a session is: by name, or by a real browser's exact `User-Agent`. */
export type SessionIdentity =
  | { browser: Browser; os: Os; version?: number; userAgent?: never; userAgentData?: never; userAgentHints?: never }
  | {
      userAgent: string;
      /** `navigator.userAgentData`, or its JSON. */
      userAgentData?: string | Readonly<Record<string, unknown>>;
      userAgentHints?: Readonly<Record<string, string>>;
      browser?: never;
      os?: never;
      version?: never;
    };

/** How a session is built: `browser` and `os`, or `userAgent`, are required. */
export type SessionOptions = Omit<
  NativeSessionOptions,
  "browser" | "os" | "version" | "userAgent" | "userAgentData" | "userAgentHints"
> &
  SessionIdentity & {
    /** A limiter shared between sessions; this session's requests to each site wait for its limit in `lane`. */
    limiter?: Limiter;
    /** Client hints shared between sessions, so origins get the hints they asked for up front. */
    hintMemory?: HintMemory;
  };

/** Request headers, sent after the persona's in this order. */
export type HeadersInit = ReadonlyArray<readonly [string, string]> | Readonly<Record<string, string>>;

/** What a request sends besides its method and URL. */
export interface RequestInit {
  headers?: HeadersInit;
  /** Sent with `content-length`; a `POST` or `PUT` without one sends `content-length: 0`. */
  body?: string | Uint8Array;
}

/**
 * A cookie in the format of the Chrome DevTools protocol's `Network.Cookie` and Playwright's
 * `cookies()`, so cookies a real browser earned import as they are. Fields such as `size` are
 * ignored.
 */
export interface Cookie {
  name: string;
  value: string;
  /** `.example.com` for a cookie its subdomains get too, `example.com` for that host only. */
  domain: string;
  /** `/` when left out. */
  path?: string;
  /** Seconds since the Unix epoch, or `-1` (the default) for a session cookie. */
  expires?: number;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: "Strict" | "Lax" | "None";
  /** What the jar keeps longest when a site or the jar is full; `Medium` when left out. */
  priority?: "Low" | "Medium" | "High";
}

/**
 * One browser identity for life: one persona, one HTTP/2 connection per origin, one cookie jar.
 * A retry with another identity is a new session.
 */
export declare class Session {
  /** @throws {TwinrError} when the settings contradict each other or the persona. */
  constructor(options: SessionOptions);
  /**
   * Adds cookies to the jar, such as the clearance a real browser earned; expired ones are skipped.
   * @throws {CookieError} when one breaks the jar's rules; nothing is imported then.
   */
  importCookies(cookies: readonly Cookie[]): void;
  /** Every unexpired cookie in the jar, session cookies included. */
  exportCookies(): Cookie[];
  /** A `GET` navigation; resolves after every redirect, rejects with a {@link TwinrError}. */
  get(url: string, init?: Pick<RequestInit, "headers">): Promise<Response>;
  /** A navigation with `method`, such as `POST` for a form. */
  request(method: string, url: string, init?: RequestInit): Promise<Response>;
}

/** The response a navigation ended on. Headers, body and text convert on first read. */
export declare class Response {
  private constructor();
  readonly status: number;
  /** The URL that answered: the request's, or the last redirect's. */
  readonly url: string;
  /** Whether the response is a wall, a throttle or an empty shell. */
  readonly verdict: Verdict;
  /** Header fields in the order received, names in lowercase. */
  readonly headers: ReadonlyArray<readonly [string, string]>;
  /** The first value of the header `name`. */
  header(name: string): string | undefined;
  /** The body with its content codings undone. */
  readonly body: Buffer;
  /** The body as UTF-8, with invalid bytes replaced. */
  text(): string;
  json(): unknown;
}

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
