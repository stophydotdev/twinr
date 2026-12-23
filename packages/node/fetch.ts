import { Session, type SessionOptions, type Verdict } from "./index";

/** A standard `Response` that also says whether a bot wall answered instead of the page. */
export type FetchResponse = Response & { readonly verdict: Verdict };

export type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<FetchResponse>;

const NO_BODY = new Set([204, 205, 304]);

/**
 * A `fetch` that sends as the browser `options` picks, the newest Chrome on Linux when left out.
 * Calls share connections but no cookies, as Node's own `fetch` keeps none.
 */
export function createFetch(options: SessionOptions = { browser: "chrome", os: "linux" }): Fetch {
  let session: Session | undefined;
  return async (input, init) => {
    if (init !== undefined && "dispatcher" in init) {
      throw new TypeError("twinr's fetch takes no dispatcher; give createFetch a proxy");
    }
    const request = new Request(input, init);
    const { method, redirect, signal } = request;
    const body = request.body === null ? undefined : new Uint8Array(await request.arrayBuffer());
    session ??= new Session(options);
    const sent = { headers: [...request.headers], body, signal, redirect: redirect === "follow" ? redirect : "manual" } as const;
    const page = await session.fork().request(method, request.url, sent).catch((error: unknown) => {
      if (signal.aborted) throw signal.reason;
      throw new TypeError("fetch failed", { cause: error });
    });
    const { status, verdict } = page;
    if (redirect === "error" && status >= 300 && status < 400 && page.header("location") !== undefined) {
      throw new TypeError("fetch failed", { cause: new Error("unexpected redirect") });
    }
    const content = NO_BODY.has(status) || method === "HEAD" ? null : new Uint8Array(page.body);
    const headers = page.headers.map(([name, value]): [string, string] => [name, value]);
    const valid = status >= 200 && status <= 599;
    const response = new Response(content, { status: valid ? status : 200, headers });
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
