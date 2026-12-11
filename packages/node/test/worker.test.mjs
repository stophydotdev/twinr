import assert from "node:assert/strict";
import { once } from "node:events";
import { test } from "node:test";
import { Worker } from "node:worker_threads";

import { Session } from "../index.mjs";
import { h2Server } from "./server.mjs";

test("a worker exits after its last request even when its session stays reachable", { timeout: 5000 }, async (t) => {
  const server = await h2Server((_, response) => response.end("done"));
  t.after(server.close);
  const binding = new URL("../index.mjs", import.meta.url).href;
  const source = `
    import { parentPort, workerData } from "node:worker_threads";
    import { Session } from ${JSON.stringify(binding)};
    globalThis.session = new Session({ browser: "chrome", os: "linux", ca: workerData.ca });
    parentPort.postMessage((await session.get(workerData.url)).text());
  `;
  const worker = new Worker(new URL(`data:text/javascript,${encodeURIComponent(source)}`), { workerData: { url: server.url, ca: server.ca.toString() } });
  t.after(() => worker.terminate());
  const exit = once(worker, "exit");
  assert.deepEqual(await once(worker, "message"), ["done"]);
  assert.deepEqual(await exit, [0]);
});

test("terminating a worker with a request in flight leaves other sessions usable", { timeout: 5000 }, async (t) => {
  let start;
  const started = new Promise((resolve) => { start = resolve; });
  const server = await h2Server((request, response) => {
    if (request.url === "/pending") start(() => response.end("late"));
    else response.end("done");
  });
  t.after(server.close);
  const binding = new URL("../index.mjs", import.meta.url).href;
  const source = `
    import { workerData } from "node:worker_threads";
    import { Session } from ${JSON.stringify(binding)};
    const session = new Session({ browser: "chrome", os: "linux", ca: workerData.ca });
    await session.get(workerData.url + "/pending");
  `;
  const worker = new Worker(new URL(`data:text/javascript,${encodeURIComponent(source)}`), { workerData: { url: server.url, ca: server.ca.toString() } });
  t.after(() => worker.terminate());
  const finish = await started;
  await worker.terminate();
  finish();
  const session = new Session({ browser: "chrome", os: "linux", ca: server.ca });
  assert.equal((await session.get(server.url)).text(), "done");
});
