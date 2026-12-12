"use strict";

const { CompletionQueue, Limiter, NativeResponse, NativeSession } = loadNative();

/**
 * The addon: `twinr.node` from `npm run build`, else the prebuilt one for this platform, from
 * `npm run build:platform` here or from its `@stophy/twinr-<platform>` package.
 */
function loadNative() {
  const { platform, arch } = process;
  const libc = platform === "linux" ? (process.report.getReport().header.glibcVersionRuntime ? "-gnu" : "-musl") : "";
  const abi = platform === "win32" ? "-msvc" : libc;
  const triple = `${platform}-${arch}${abi}`;
  const tried = [];
  for (const path of ["./twinr.node", `./twinr.${triple}.node`, `@stophy/twinr-${triple}`]) {
    try {
      return require(path);
    } catch (error) {
      if (error?.code !== "MODULE_NOT_FOUND") throw error;
      tried.push(path);
    }
  }
  throw new Error(`twinr has no build for ${triple}; tried ${tried.join(", ")}`);
}

class TwinrError extends Error {
  constructor(detail) {
    super(detail.message);
    Object.assign(this, detail);
    this.name = new.target.name;
  }
}

const CODES = [
  "PersonaJson",
  "InvalidPersona",
  "NoBrowser",
  "NoOs",
  "NoProfile",
  "InvalidLocale",
  "Conflict",
  "Tls",
  "InvalidUrl",
  "UnsupportedScheme",
  "InvalidProxy",
  "ProxyRefused",
  "ProxyFailed",
  "PrivateAddress",
  "Io",
  "ConnectTimeout",
  "Timeout",
  "Overloaded",
  "BodyTooLarge",
  "Http1",
  "H1",
  "H2",
  "TooManyRedirects",
  "Decode",
  "InvalidHeader",
  "InvalidBody",
  "Cookie",
  "Checkpoint",
];

const errors = Object.fromEntries(
  CODES.map((code) => {
    const name = `${code}Error`;
    return [name, { [name]: class extends TwinrError {} }[name]];
  }),
);

function typedError(error) {
  if (error?.code === "GenericFailure" && error.message.startsWith("{")) {
    const detail = JSON.parse(error.message);
    return new errors[`${detail.code}Error`](detail);
  }
  return error;
}

class Response {
  #native;
  #verdict;
  #headers;
  #body;

  constructor(native) {
    this.#native = native;
  }

  get status() {
    return this.#native.status;
  }

  get url() {
    return this.#native.url;
  }

  get verdict() {
    return (this.#verdict ??= this.#native.verdict);
  }

  get headers() {
    return (this.#headers ??= this.#native.headers());
  }

  header(name) {
    const lower = name.toLowerCase();
    return this.headers.find(([field]) => field === lower)?.[1];
  }

  get body() {
    return (this.#body ??= this.#native.takeBody());
  }

  text() {
    return this.body.toString("utf8");
  }

  json() {
    return JSON.parse(this.text());
  }
}

const resolvers = [];
const rejecters = [];
const freeIds = [];

function settle(id, value) {
  const resolve = resolvers[id];
  const reject = rejecters[id];
  resolvers[id] = rejecters[id] = undefined;
  freeIds.push(id);
  if (value instanceof NativeResponse) {
    resolve(new Response(value));
  } else {
    reject(typedError(value));
  }
}

const completions = new CompletionQueue((results, value) => {
  if (typeof results === "number") {
    settle(results, value);
  } else {
    for (let index = 0; index < results.length; index += 2) {
      settle(results[index], results[index + 1]);
    }
  }
});

const pairs = (given) =>
  given === undefined || Array.isArray(given) ? given : Object.entries(given);

const textPairs = (given) =>
  given === undefined
    ? undefined
    : (typeof given[Symbol.iterator] === "function" ? [...given] : Object.entries(given)).map(
        ([name, value]) => [String(name), String(value)],
      );

function nativeInit(method, init) {
  if (init === undefined) {
    return method === "GET" ? undefined : { method };
  }
  const [user, password] = init.auth ?? [];
  return {
    method,
    headers: pairs(init.headers),
    body: init.body,
    params: textPairs(init.params),
    form: textPairs(init.form),
    json: init.json === undefined ? undefined : JSON.stringify(init.json),
    user,
    password,
    bearer: init.bearer,
    timeout: init.timeout,
    followRedirects: init.redirect === undefined ? undefined : init.redirect !== "manual",
    maxRedirects: init.maxRedirects,
  };
}

class Session {
  #native;

  constructor(options) {
    const version = options?.version;
    if (version !== undefined && !(Number.isInteger(version) && version >= 0 && version <= 0xffff)) {
      throw new TypeError(`version must be a whole number from 0 to 65535, not ${version}`);
    }
    try {
      this.#native = new NativeSession(options, options?.limiter);
    } catch (error) {
      throw typedError(error);
    }
  }

  #send(url, init) {
    const id = freeIds.length > 0 ? freeIds.pop() : resolvers.length;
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

  importCookies(cookies) {
    try {
      this.#native.importCookies(JSON.stringify(cookies));
    } catch (error) {
      throw typedError(error);
    }
  }

  exportCookies() {
    return JSON.parse(this.#native.exportCookies());
  }

  request(method, url, init) {
    return this.#send(url, nativeInit(method, init));
  }
}

for (const method of ["get", "post", "put", "patch", "delete", "head", "options"]) {
  const upper = method.toUpperCase();
  Session.prototype[method] = function (url, init) {
    return this.request(upper, url, init);
  };
}

module.exports = { Session, Response, Limiter, TwinrError, ...errors };
