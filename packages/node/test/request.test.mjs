import assert from "node:assert/strict";
import { after, before, test } from "node:test";

import { InvalidBodyError, Session, TimeoutError, TooManyRedirectsError } from "../index.mjs";
import { h2Server } from "./server.mjs";

let server;

before(async () => {
  server = await h2Server((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      if (request.url === "/redirect") {
        response.writeHead(302, { location: "/" });
        response.end();
      } else if (request.url === "/slow") {
        setTimeout(() => response.end(), 5000).unref();
      } else {
        const { method, url, headers } = request;
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify({ method, url, headers, body: Buffer.concat(chunks).toString() }));
      }
    });
  });
});

after(() => server.close());

const session = () =>
  new Session({ browser: "chrome", os: "linux", ca: server.ca, allowPrivateAddresses: true });

test("params, form, json and auth go out as a browser sends them", async () => {
  const opened = session();
  const echo = async (sent) => (await sent).json();

  let seen = await echo(opened.get(`${server.url}/q?a=1`, { params: { b: "x y", n: 2 } }));
  assert.deepEqual([seen.method, seen.url], ["GET", "/q?a=1&b=x+y&n=2"]);

  seen = await echo(opened.post(`${server.url}/f`, { form: new URLSearchParams({ name: "a b" }), auth: ["ann", "pw"] }));
  assert.deepEqual(
    [seen.body, seen.headers["content-type"], seen.headers.authorization],
    ["name=a+b", "application/x-www-form-urlencoded", "Basic YW5uOnB3"],
  );

  seen = await echo(opened.put(`${server.url}/j`, { json: { k: [1, "é"] }, bearer: "tok" }));
  assert.deepEqual(
    [seen.method, seen.body, seen.headers["content-type"], seen.headers.authorization],
    ["PUT", '{"k":[1,"é"]}', "application/json", "Bearer tok"],
  );

  seen = await echo(opened.patch(`${server.url}/t`, { json: 1, headers: { "content-type": "text/plain" } }));
  assert.deepEqual([seen.method, seen.headers["content-type"]], ["PATCH", "text/plain"]);

  seen = await echo(opened.delete(`${server.url}/d`, { params: [["x", "1"], ["x", "2"]] }));
  assert.deepEqual([seen.method, seen.url], ["DELETE", "/d?x=1&x=2"]);
  assert.equal((await opened.head(`${server.url}/h`)).body.length, 0);
  assert.equal((await echo(opened.options(`${server.url}/o`))).method, "OPTIONS");
});

test("redirects and the timeout can be set per request", async () => {
  const opened = session();
  const stopped = await opened.get(`${server.url}/redirect`, { redirect: "manual" });
  assert.deepEqual([stopped.status, stopped.header("location")], [302, "/"]);
  await assert.rejects(opened.get(`${server.url}/redirect`, { maxRedirects: 0 }), TooManyRedirectsError);
  await assert.rejects(opened.get(`${server.url}/slow`, { timeout: 0.2 }), TimeoutError);
});

test("a json value JSON.stringify cannot write fails before anything is sent", async () => {
  assert.throws(() => session().post(`${server.url}/`, { json: 1n }), TypeError);
  assert.equal(typeof InvalidBodyError, "function");
});
