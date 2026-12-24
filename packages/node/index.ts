import type * as Native from "./native";
import type { Browser, LimitSnapshot, LimiterOptions, Os, SessionOptions as NativeSessionOptions, Vendor, Verdict } from "./native";
import { type TwinrError, errorClasses } from "./errors";

export type { Browser, LimiterOptions, LimitSnapshot, Os, Vendor, Verdict };
export {
  TwinrError,
  PersonaJsonError,
  InvalidPersonaError,
  NoBrowserError,
  NoOsError,
  NoProfileError,
  UserAgentError,
  InvalidLocaleError,
  ConflictError,
  TlsError,
  InvalidUrlError,
  UnsupportedSchemeError,
  InvalidProxyError,
  ProxyRefusedError,
  ProxyFailedError,
  PrivateAddressError,
  NoSuchHostError,
  ResolverUnavailableError,
  IoError,
  ConnectTimeoutError,
  TimeoutError,
  HeaderTimeoutError,
  BodyIdleTimeoutError,
  CancelledError,
  BodyBudgetExceededError,
  OverloadedError,
  BodyTooLargeError,
  Http1Error,
  H1Error,
  H2Error,
  TooManyRedirectsError,
  DecodeError,
  InvalidHeaderError,
  CookieError,
  CheckpointError,
  NoPageError,
  NoSubresourcesError,
  CorsError,
  JsonError,
  WebSocketError,
} from "./errors";
export type { AnyTwinrError, TwinrErrorCode } from "./errors";

/**
 * The addon: `twinr.node` from `npm run build`, else the prebuilt one for this platform, from
 * `npm run build:platform` here or from its `@stophy/twinr-<platform>` package.
 */
function loadNative(): typeof Native {
  const { platform, arch } = process;
  const report = process.report.getReport() as { header: { glibcVersionRuntime?: string } };
  const libc = platform === "linux" ? (report.header.glibcVersionRuntime ? "-gnu" : "-musl") : "";
  const abi = platform === "win32" ? "-msvc" : libc;
  const triple = `${platform}-${arch}${abi}`;
  const tried: string[] = [];
  for (const path of ["./twinr.node", `./twinr.${triple}.node`, `@stophy/twinr-${triple}`]) {
    try {
      return require(path) as typeof Native;
    } catch (error) {
      if ((error as { code?: string } | null)?.code !== "MODULE_NOT_FOUND") throw error;
      tried.push(path);
    }
  }
  throw new Error(`twinr has no build for ${triple}; tried ${tried.join(", ")}`);
}

const native = loadNative();

/**
 * Learns how many requests each site takes at once and holds requests to it. Share one between
 * sessions with the session option `limiter`.
 */
declare class LimiterClass {
  #private;
  /** Throws when `max` is not a whole number. */
  constructor(options?: LimiterOptions);
  /** The state of `host`'s site in `lane` (`""` by default), or `null` before the limiter saw it. */
  snapshot(host: string, lane?: string): LimitSnapshot | null;
}
export const Limiter = native.Limiter as unknown as typeof LimiterClass;
export type Limiter = LimiterClass;

/**
 * The client hints each origin asked for with `accept-ch`, shared by the sessions given it as
 * `hintMemory`: a new session's first request to an origin a session of the same persona heard from
 * sends them up front, as Chrome does on a later visit. It keeps at most 10,000 asks, which never
 * expire, as Chrome's do not.
 */
declare class HintMemoryClass {
  #private;
  constructor();
  /** How many (persona, origin) asks it holds. */
  readonly size: number;
}
export const HintMemory = native.HintMemory as unknown as typeof HintMemoryClass;
export type HintMemory = HintMemoryClass;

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
  /** The locale its `accept-language` asks in, such as `de-DE`; the session's when left out. */
  locale?: string;
  /** The lane of the session's limiter that holds it; the session's when left out. */
  lane?: string;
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

/** A twinr error the addon carried as JSON in a napi `GenericFailure`, else `error` as it is. */
function typedError(error: unknown): unknown {
  const failure = error as { code?: string; message?: string } | null;
  if (failure?.code === "GenericFailure" && failure.message?.startsWith("{")) {
    const detail = JSON.parse(failure.message) as { code: keyof typeof errorClasses; message: string };
    return new errorClasses[detail.code](detail);
  }
  return error;
}

/** The response a navigation ended on. Headers, body and text convert on first read. */
export class Response {
  #native: Native.NativeResponse;
  #verdict: Verdict | undefined;
  #headers: ReadonlyArray<readonly [string, string]> | undefined;
  #body: Buffer | undefined;

  private constructor(response: Native.NativeResponse) {
    this.#native = response;
  }

  /** @internal */
  static wrap(response: Native.NativeResponse): Response {
    return new Response(response);
  }

  get status(): number {
    return this.#native.status;
  }

  /** The URL that answered: the request's, or the last redirect's. */
  get url(): string {
    return this.#native.url;
  }

  /** Whether the response is a wall, a throttle or an empty shell. */
  get verdict(): Verdict {
    return (this.#verdict ??= this.#native.verdict(this.body));
  }

  /** Header fields in the order received, names in lowercase. */
  get headers(): ReadonlyArray<readonly [string, string]> {
    return (this.#headers ??= this.#native.headers());
  }

  /** The first value of the header `name`. */
  header(name: string): string | undefined {
    const lower = name.toLowerCase();
    return this.headers.find(([field]) => field === lower)?.[1];
  }

  /** The body with its content codings undone. */
  get body(): Buffer {
    return (this.#body ??= this.#native.takeBody());
  }

  /**
   * The body as text in its encoding, as Chrome decodes a page: its byte order mark, its
   * `content-type` charset or its `<meta charset>`, else UTF-8. Invalid bytes are replaced.
   * The Rust core decodes an encoding `TextDecoder` refuses, such as `replacement`.
   */
  text(): string {
    const body = this.body;
    let decoder: TextDecoder;
    try {
      decoder = new TextDecoder(this.#native.charset);
    } catch {
      return this.#native.decode(body);
    }
    return decoder.decode(body);
  }

  json(): unknown {
    return JSON.parse(this.text());
  }
}

const resolvers: (((response: Response) => void) | undefined)[] = [];
const rejecters: (((error: unknown) => void) | undefined)[] = [];
const freeIds: number[] = [];

function settle(id: number, value: Native.NativeResponse | Error): void {
  const resolve = resolvers[id];
  const reject = rejecters[id];
  resolvers[id] = rejecters[id] = undefined;
  freeIds.push(id);
  if (value instanceof native.NativeResponse) {
    resolve?.(Response.wrap(value));
  } else {
    reject?.(typedError(value));
  }
}

const completions = new native.CompletionQueue((results, value) => {
  if (typeof results === "number") {
    settle(results, value as Native.NativeResponse | Error);
  } else {
    for (let index = 0; index < results.length; index += 2) {
      settle(results[index] as number, results[index + 1] as Native.NativeResponse | Error);
    }
  }
});

const pairs = (headers: HeadersInit | undefined): Array<[string, string]> | undefined =>
  headers === undefined || Array.isArray(headers)
    ? (headers as Array<[string, string]> | undefined)
    : Object.entries(headers as Readonly<Record<string, string>>);

/**
 * One browser identity for life: one persona, one HTTP/2 connection per origin, one cookie jar.
 * A retry with another identity is a new session.
 */
export class Session {
  #native: Native.NativeSession;

  /** @throws {TwinrError} when the settings contradict each other or the persona. */
  constructor(options: SessionOptions) {
    const version = options?.version;
    if (version !== undefined && !(Number.isInteger(version) && version >= 0 && version <= 0xffff)) {
      throw new TypeError(`version must be a whole number from 0 to 65535, not ${version}`);
    }
    const data = options?.userAgentData;
    const sent = (typeof data === "object" && data !== null ? { ...options, userAgentData: JSON.stringify(data) } : options) as NativeSessionOptions;
    try {
      const limiter = options?.limiter as unknown as Native.Limiter | undefined;
      const hints = options?.hintMemory as unknown as Native.HintMemory | undefined;
      this.#native = new native.NativeSession(sent, limiter, hints);
    } catch (error) {
      throw typedError(error);
    }
  }

  #send(url: string, init: Native.RequestInit | undefined): Promise<Response> {
    const id = freeIds.length > 0 ? (freeIds.pop() as number) : resolvers.length;
    try {
      this.#native.send(completions, id, url, init);
    } catch (error) {
      freeIds.push(id);
      throw error;
    }
    return new Promise((resolve, reject) => {
      resolvers[id] = resolve;
      rejecters[id] = reject;
    });
  }

  /**
   * Adds cookies to the jar, such as the clearance a real browser earned; expired ones are skipped.
   * @throws {CookieError} when one breaks the jar's rules; nothing is imported then.
   */
  importCookies(cookies: readonly Cookie[]): void {
    try {
      this.#native.importCookies(JSON.stringify(cookies));
    } catch (error) {
      throw typedError(error);
    }
  }

  /** Every unexpired cookie in the jar, session cookies included. */
  exportCookies(): Cookie[] {
    return JSON.parse(this.#native.exportCookies()) as Cookie[];
  }

  /** A `GET` navigation; resolves after every redirect, rejects with a {@link TwinrError}. */
  get(url: string, init?: Pick<RequestInit, "headers" | "locale" | "lane">): Promise<Response> {
    const sent = init === undefined ? undefined : { headers: pairs(init.headers), locale: init.locale, lane: init.lane };
    return this.#send(url, sent);
  }

  /** A navigation with `method`, such as `POST` for a form. */
  request(method: string, url: string, init?: RequestInit): Promise<Response> {
    const sent = {
      method,
      headers: pairs(init?.headers),
      body: init?.body as Native.RequestInit["body"],
      locale: init?.locale,
      lane: init?.lane,
    };
    return this.#send(url, sent);
  }
}
