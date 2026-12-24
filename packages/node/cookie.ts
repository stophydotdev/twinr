/** The key of a `Partitioned` cookie, as the Chrome DevTools protocol writes it. */
export interface CookiePartitionKey {
  /** The site of the page in the address bar, such as `https://example.com`. */
  topLevelSite: string;
  /** Whether the request went to another site than that one, or came from a frame of one. */
  hasCrossSiteAncestor: boolean;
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
  /**
   * What a `Partitioned` cookie is kept for: only requests with the same key get it. Exported as an
   * object; Playwright's string, the site alone, is taken too, and its `addCookies` wants that back.
   */
  partitionKey?: CookiePartitionKey | string;
}
