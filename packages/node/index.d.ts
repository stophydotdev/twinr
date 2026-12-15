import type {
  Browser,
  LimiterOptions,
  LimitSnapshot,
  Os,
  SessionOptions as NativeSessionOptions,
  Vendor,
  Verdict,
} from "./native";

export type { Browser, LimiterOptions, LimitSnapshot, Os, Vendor, Verdict };
export * from "./errors";
import type { TwinrError } from "./errors";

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
