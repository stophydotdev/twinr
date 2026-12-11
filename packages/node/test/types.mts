import { Session, TwinrError, type AnyTwinrError, type Browser, type Os, type Vendor } from "@stophy/twinr";

const session = new Session({ browser: "chrome", os: "linux", version: 159, locale: "de-DE" });
new Session({ browser: "chrome", os: "linux" });
// @ts-expect-error a typo in the browser fails type-checking
new Session({ browser: "chrom", os: "linux" });
// @ts-expect-error so does an operating system twinr has no profile values for
new Session({ browser: "chrome", os: "windows-xp" });
// @ts-expect-error the operating system is required
new Session({ browser: "chrome" });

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
  }
}
