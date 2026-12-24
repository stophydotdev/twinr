import assert from "node:assert/strict";
import { after, before, test } from "node:test";

import {
  BodyBudgetExceededError,
  BodyTooLargeError,
  CookieError,
  HeaderTimeoutError,
  BodyIdleTimeoutError,
  Limiter,
  OverloadedError,
  Session,
  TimeoutError,
  TooManyRedirectsError,
  TwinrError,
} from "../index.mjs";
import { h2Server } from "./server.mjs";

let server;
let flaky = 0;

before(async () => {
  server = await h2Server((request, response) => {
    if (request.url === "/slow") {
      setTimeout(() => response.end("late"), 2000);
    } else if (request.url === "/big") {
      response.end("x".repeat(4096));
    } else if (request.url === "/loop") {
      response.writeHead(302, { location: "/loop" });
      response.end();
    } else if (request.url === "/flaky") {
      flaky += 1;
      response.writeHead(flaky % 2 === 1 ? 502 : 200);
      response.end();
    } else if (request.url === "/throttled") {
      response.writeHead(429, { "retry-after": "60" });
      response.end();
    } else {
      response.end("ok");
    }
  });
});

after(() => server.close());

const session = (options = {}) =>
  new Session({ browser: "chrome", os: "linux", ca: server.ca, allowPrivateAddresses: true, ...options });

test("timeout, body size and redirect limits fail with their errors", async () => {
  await assert.rejects(session({ timeout: 0.2 }).get(`${server.url}/slow`), TimeoutError);
  await assert.rejects(session({ maxBodySize: 1024 }).get(`${server.url}/big`), (error) => error instanceof BodyTooLargeError && error.limit === 1024);
  await assert.rejects(session({ maxRedirects: 3 }).get(`${server.url}/loop`), (error) => error instanceof TooManyRedirectsError && error.limit === 3);
  assert.throws(() => session({ connectTimeout: -1 }), /connectTimeout must be a number of seconds/);
  assert.throws(() => session({ bodyIdleTimeout: -1 }), /bodyIdleTimeout must be a number of seconds/);
  assert.throws(() => session({ timeout: 1e19 }), /timeout must be a number of seconds/);
  for (const retries of [-1, 1.5, Number.NaN, 2 ** 53]) {
    assert.throws(() => session({ retries }), /retries must be a whole number/);
  }
  assert.throws(() => new Limiter({ max: -2 }), /max must be a whole number/);
});

test("redirect picks which redirects are followed and sensitiveHeaders is taken", async () => {
  const manual = await session({ redirect: "manual", sensitiveHeaders: ["x-api-key"] }).get(`${server.url}/loop`);
  assert.equal(manual.status, 302);
  await assert.rejects(session({ redirect: "same-origin", maxRedirects: 1 }).get(`${server.url}/loop`), TooManyRedirectsError);
  assert.throws(() => session({ redirect: "never" }), /redirect: no such policy/);
});

test("the header timeout and body budget errors are twinr errors of their own", () => {
  for (const [Class, name] of [
    [HeaderTimeoutError, "HeaderTimeoutError"],
    [BodyIdleTimeoutError, "BodyIdleTimeoutError"],
    [BodyBudgetExceededError, "BodyBudgetExceededError"],
  ]) {
    assert.ok(Class.prototype instanceof TwinrError);
    assert.equal(Class.name, name);
  }
  assert.notEqual(HeaderTimeoutError, TimeoutError);
});

test("retries 0 returns a gateway failure that the default tries again", async () => {
  flaky = 0;
  assert.equal((await session({ retries: 0 }).get(`${server.url}/flaky`)).status, 502);
  flaky = 0;
  assert.equal((await session().get(`${server.url}/flaky`)).status, 200);
});

test("a shared limiter learns from one session's throttle and holds back another's requests", async () => {
  const limiter = new Limiter({ max: 8 });
  assert.equal(limiter.snapshot("localhost", "api"), null);
  const first = session({ limiter, lane: "api" });
  assert.equal((await first.get(`${server.url}/throttled`)).status, 429);
  const seen = limiter.snapshot("localhost", "api");
  assert.equal(seen.limit, 4);
  assert.equal(seen.inFlight, 0);
  assert.ok(seen.pausedFor > 50 && seen.pausedFor <= 60, `${seen.pausedFor}`);
  assert.ok(seen.sinceBackoff >= 0 && seen.sinceBackoff < 5);
  const second = session({ limiter, lane: "api", timeout: 1 });
  await assert.rejects(second.get(`${server.url}/`), (error) => error instanceof OverloadedError && error.site === "localhost" && error.lane === "api");
  assert.equal((await session({ limiter, lane: "other" }).get(`${server.url}/`)).status, 200);
  assert.equal((await second.get(`${server.url}/`, { lane: "other" })).status, 200);
  assert.throws(() => session({ lane: "api" }), /lane needs a limiter/);
});

test("cookies a browser exported import, go out and come back out", async () => {
  const seen = [];
  const echo = await h2Server((request, response) => {
    seen.push(request.headers.cookie);
    response.end("ok");
  });
  try {
    const session = new Session({ browser: "chrome", os: "linux", ca: echo.ca, allowPrivateAddresses: true });
    session.importCookies([
      { name: "cf_clearance", value: "abc", domain: "localhost", path: "/", expires: 4102444800, httpOnly: true, secure: true, sameSite: "None", size: 15 },
    ]);
    await session.get(`${echo.url}/`);
    assert.equal(seen.at(-1), "cf_clearance=abc");
    const exported = session.exportCookies();
    assert.deepEqual(exported.map(({ name, domain, sameSite }) => [name, domain, sameSite]), [["cf_clearance", "localhost", "None"]]);
    assert.throws(() => session.importCookies([{ name: "x", value: "y", domain: "a b" }]), CookieError);
    assert.throws(() => session.importCookies([{ value: "no name" }]), CookieError);
    assert.equal(session.exportCookies().length, 1);
    const partitioned = { name: "p", value: "1", domain: "example.com", secure: true };
    session.importCookies([{ ...partitioned, partitionKey: "https://example.com" }]);
    const key = { topLevelSite: "https://example.com", hasCrossSiteAncestor: false };
    assert.deepEqual(session.exportCookies().find(({ name }) => name === "p").partitionKey, key);
  } finally {
    echo.close();
  }
});
