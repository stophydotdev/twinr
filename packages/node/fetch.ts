import { type Cookie, Session, type SessionOptions, type Verdict } from "./index";

/** A standard `Response` that also says whether a bot wall answered instead of the page. */
export type FetchResponse = Response & { readonly verdict: Verdict };

export type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<FetchResponse>;

const NO_BODY = new Set([204, 205, 304]);
const REDIRECTS = new Set([301, 302, 303, 307, 308]);

/** Rejects with `signal`'s reason once it aborts. */
const aborted = (signal: AbortSignal): Promise<never> =>
  new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));

/** The cookies `request` names in a `cookie` header, for its host alone. */
function cookies({ headers, url }: Request): Cookie[] {
  const pairs = (headers.get("cookie") ?? "").split(";").filter((pair) => pair.trim() !== "");
  return pairs.map((pair) => {
    const [name, ...value] = pair.split("=") as [string, ...string[]];
    return { name: name.trim(), value: value.join("=").trim(), domain: new URL(url).hostname, secure: /^\s*__(Secure|Host)-/.test(name) };
  });
}

/**
 * A `fetch` that sends as the browser `options` picks, the newest Chrome on Linux when left out.
 * Calls share connections but no cookies.
 */
export function createFetch(options: SessionOptions = { browser: "chrome", os: "linux" }): Fetch {
  let session: Session | undefined;
  return async (input, init) => {
    if ((init as { dispatcher?: unknown } | null | undefined)?.dispatcher != null) {
      throw new TypeError("twinr's fetch takes no dispatcher; give createFetch a proxy");
    }
    const request = new Request(input, init ?? undefined);
    const { method, redirect, signal } = request;
    const body = request.body === null ? undefined : new Uint8Array(await Promise.race([request.arrayBuffer(), aborted(signal)]));
    session ??= new Session(options);
    const own = session.fork();
    const headers = [...request.headers].filter(([name]) => name !== "cookie");
    own.importCookies(cookies(request));
    const sent = { headers, body, signal, redirect: redirect === "follow" ? redirect : "manual" } as const;
    const page = await own.request(method, request.url, sent).catch((error: unknown) => {
      if (signal.aborted) throw signal.reason;
      throw new TypeError("fetch failed", { cause: error });
    });
    const { status, verdict } = page;
    if (redirect === "error" && REDIRECTS.has(status)) {
      throw new TypeError("fetch failed", { cause: new Error("unexpected redirect") });
    }
    const content = NO_BODY.has(status) || method === "HEAD" ? null : new Uint8Array(page.body);
    const received = page.headers.map(([name, value]): [string, string] => [name, Buffer.from(value).toString("latin1")]);
    const valid = status >= 200 && status <= 599;
    const response = new Response(content, { status: valid ? status : 200, headers: received });
    const url = withoutFragment(page.url);
    const read = { url, redirected: url !== withoutFragment(request.url), verdict, ...(valid ? {} : { status, ok: false }) };
    for (const [name, value] of Object.entries(read)) {
      Object.defineProperty(response, name, { value, enumerable: true });
    }
    return response as FetchResponse;
  };
}

const withoutFragment = (url: string): string => url.split("#", 1)[0] as string;

/** `fetch` as the newest bundled Chrome on Linux. */
export const fetch: Fetch = createFetch();
