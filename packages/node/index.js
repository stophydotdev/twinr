"use strict";

const { CompletionQueue, NativeResponse, NativeSession } = require("./twinr.node");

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

function settle(id, value) {
  const { resolve, reject } = pending.get(id);
  pending.delete(id);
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

function send(session, url, init) {
  let id;
  do {
    id = nextId;
    nextId = (nextId + 1) >>> 0;
  } while (pending.has(id));
  session.send(completions, id, url, init);
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
  });
}

const pairs = (headers) =>
  headers === undefined || Array.isArray(headers) ? headers : Object.entries(headers);

class Session {
  #native;

  constructor(options) {
    const version = options?.version;
    if (version !== undefined && !(Number.isInteger(version) && version >= 0 && version <= 0xffff)) {
      throw new TypeError(`version must be a whole number from 0 to 65535, not ${version}`);
    }
    try {
      this.#native = new NativeSession(options);
    } catch (error) {
      throw typedError(error);
    }
  }

  get(url, init) {
    const native = init === undefined ? undefined : { headers: pairs(init.headers) };
    return send(this.#native, url, native);
  }

  request(method, url, init) {
    const native = { method, headers: pairs(init?.headers), body: init?.body };
    return send(this.#native, url, native);
  }
}

module.exports = { Session, Response, TwinrError, ...errors };
