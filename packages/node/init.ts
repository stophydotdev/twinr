/** Request headers, sent after the persona's in this order. */
export type HeadersInit = ReadonlyArray<readonly [string, string]> | Readonly<Record<string, string>>;

/** What a request sends besides its method and URL. */
export interface RequestInit {
  headers?: HeadersInit;
  /** The locale its `accept-language` asks in, such as `de-DE`; the session's when left out. */
  locale?: string;
  /** The lane of the session's limiter that holds it; the session's when left out. */
  lane?: string;
  /** Sent with `content-length`; a `POST` or `PUT` without one sends `content-length: 0`. */
  body?: string | Uint8Array;
  /** Seconds this request may take, in place of the session's `timeout`. */
  timeout?: number;
  /** Which redirects it follows, in place of the session's `redirect`. */
  redirect?: "follow" | "same-origin" | "manual";
  /** Stops the request when it aborts; the promise then rejects with the signal's reason. */
  signal?: AbortSignal;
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
