import { HintMemory, Limiter, Session, TwinrError, type AnyTwinrError, type TwinrErrorCode, type Browser, type Cookie, type LimitSnapshot, type Os, type Vendor } from "@stophy/twinr";
import { createFetch, fetch as twinrFetch } from "@stophy/twinr/fetch";

const session = new Session({ browser: "chrome", os: "linux", version: 159, locale: "de-DE" });
new Session({ browser: "chrome", os: "linux" });
new Session({ browser: "chrome", os: "linux", resolve: { "lab.example": ["10.0.0.7", "::1"] } });
// @ts-expect-error a typo in the browser fails type-checking
new Session({ browser: "chrom", os: "linux" });
// @ts-expect-error so does an operating system twinr has no profile values for
new Session({ browser: "chrome", os: "windows-xp" });
// @ts-expect-error the operating system is required
new Session({ browser: "chrome" });

new Session({ userAgent: "Mozilla/5.0", userAgentData: { mobile: false }, userAgentHints: { "sec-ch-ua-mobile": "?0" } });
// @ts-expect-error a user agent picks the browser, so naming one too fails type-checking
new Session({ userAgent: "Mozilla/5.0", browser: "chrome", os: "linux" });

const browser: Browser = "firefox";
const os: Os = "linux";
new Session({ browser, os });

try {
  const page = await session.get("https://example.com", { headers: { referer: "https://example.com/" } });
  const status: number = page.status;
  const body: Buffer = page.body;
  switch (page.verdict.kind) {
    case "ok":
    case "hollow":
    case "refused":
      break;
    case "walled": {
      const signal: string = page.verdict.signal;
      const vendor: Vendor = page.verdict.vendor;
      const named: Vendor[] = ["cloudflare", "aws-waf", "safeline", "siteground", "other"];
      // @ts-expect-error a vendor twinr does not name
      const unknown: Vendor = "acme";
      // @ts-expect-error only a throttle carries retryAfter
      page.verdict.retryAfter;
      void [signal, vendor, named, unknown];
      break;
    }
    case "throttled": {
      const wait: number | undefined = page.verdict.retryAfter;
      void wait;
      break;
    }
    default: {
      const exhaustive: never = page.verdict;
      void exhaustive;
    }
  }
  void [status, body];
} catch (caught) {
  if (caught instanceof TwinrError) {
    const error = caught as AnyTwinrError;
    if (error.code === "NoProfile") {
      const range: [number, number] = [error.oldest, error.newest];
      void range;
    }
    // @ts-expect-error codes are the twinr::Error variants
    if (error.code === "Nope") void 0;
    const everyCodeHasItsClass: TwinrErrorCode extends AnyTwinrError["code"] ? true : never = true;
    void everyCodeHasItsClass;
  }
}

const limiter = new Limiter({ max: 64 });
const hints: number = new HintMemory().size;
new Session({ browser: "chrome", os: "linux", hintMemory: new HintMemory() });
void hints;
new Session({ browser: "chrome", os: "linux", limiter, lane: "api", timeout: 10, connectTimeout: 2.5, retries: 0, maxBodySize: 1 << 20, maxRedirects: 5, redirect: "same-origin", sensitiveHeaders: ["x-api-key"], maxConnections: 8, idleTimeout: 60 });
const snapshot: LimitSnapshot | null = limiter.snapshot("example.com", "api");
const inFlight: number | undefined = snapshot?.inFlight;
void inFlight;
// @ts-expect-error a limiter is a Limiter, not its options
new Session({ browser: "chrome", os: "linux", limiter: { max: 1 } });
// @ts-expect-error nor an object shaped like one
new Session({ browser: "chrome", os: "linux", limiter: { snapshot: () => null } });
const cookies: Cookie[] = session.exportCookies();
session.importCookies([{ name: "a", value: "b", domain: "example.com", sameSite: "Lax" }]);
// @ts-expect-error sameSite is one of Chrome's three values
session.importCookies([{ name: "a", value: "b", domain: "example.com", sameSite: "lax" }]);
void cookies;

const page = await twinrFetch("https://example.com", { method: "POST", body: new URLSearchParams(), signal: AbortSignal.timeout(1) });
const kind: "ok" | "walled" | "throttled" | "refused" | "hollow" = page.verdict.kind;
const standard: globalThis.Response = page;
createFetch({ browser: "firefox", os: "linux" })(new URL("https://example.com"));
export { kind, standard };
