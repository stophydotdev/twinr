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

const pending = new Map();
let nextId = 0;
let activeSessions = 0;

function settle(id, value) {
  const { resolve, reject, finish } = pending.get(id);
  pending.delete(id);
  finish();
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

function sendBatched(session, url, init, finish) {
  let id;
  do {
    id = nextId;
    nextId = (nextId + 1) >>> 0;
  } while (pending.has(id));
  session.sendBatched(completions, id, url, init);
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject, finish });
  });
}

const pairs = (headers) =>
  headers === undefined || Array.isArray(headers) ? headers : Object.entries(headers);

class Session {
  #native;
  #activeRequests = 0;

  #finish = () => {
    this.#activeRequests -= 1;
    if (this.#activeRequests === 0) activeSessions -= 1;
  };

  #resolveUnbatched = (native) => {
    this.#finish();
    return new Response(native);
  };

  #rejectUnbatched = (error) => {
    this.#finish();
    throw typedError(error);
  };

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
    if (this.#activeRequests === 0) activeSessions += 1;
    this.#activeRequests += 1;
    try {
      if (activeSessions === 1) {
        return this.#native.send(completions, url, init).then(this.#resolveUnbatched, this.#rejectUnbatched);
      }
      return sendBatched(this.#native, url, init, this.#finish);
    } catch (error) {
      this.#finish();
      throw error;
    }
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

  get(url, init) {
    const native = init === undefined ? undefined : { headers: pairs(init.headers) };
    return this.#send(url, native);
  }

  request(method, url, init) {
    const native = { method, headers: pairs(init?.headers), body: init?.body };
    return this.#send(url, native);
  }
}

module.exports = { Session, Response, Limiter, TwinrError, ...errors };
