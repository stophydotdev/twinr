// The scenarios bench/run.py runs, for any Node client. Each bench_<client>.mjs calls main with
// session(ca) for a new session, get(session, url) resolving to [status, body bytes], peet(), and
// page(url) resolving to [status, final url, [[name, value]], body] from a fresh session.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { once } from "node:events";

const SETTLE_MS = 500;
const LINUX_TICKS_PER_SECOND = 100;

const cpuSeconds = () => {
  const { user, system } = process.cpuUsage();
  return (user + system) / 1e6;
};

const rssKib = () => {
  const line = readFileSync("/proc/self/status", "utf8")
    .split("\n")
    .find((entry) => entry.startsWith("VmRSS:"));
  return Number.parseInt(line.split(/\s+/)[1], 10);
};

const threadCpu = () => {
  const byName = {};
  for (const tid of readdirSync("/proc/self/task")) {
    try {
      const name = readFileSync(`/proc/self/task/${tid}/comm`, "utf8").trim();
      const fields = readFileSync(`/proc/self/task/${tid}/stat`, "utf8").split(") ").at(-1).split(" ");
      byName[name] = (byName[name] ?? 0) + (Number(fields[11]) + Number(fields[12])) / LINUX_TICKS_PER_SECOND;
    } catch {}
  }
  return byName;
};

const since = (before, after) =>
  Object.fromEntries(Object.entries(after).map(([name, cpu]) => [name, cpu - (before[name] ?? 0)]));

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const emit = (fields) => process.stdout.write(`${JSON.stringify(fields)}\n`);
let session;
let get;

async function good(client, url, bodyBytes) {
  try {
    const [status, bytes] = await get(client, url);
    return status === 200 && bytes === bodyBytes;
  } catch {
    return false;
  }
}

function percentileMs(sorted, share) {
  if (sorted.length === 0) return 0;
  const rank = Math.ceil((sorted.length * share) / 100);
  return sorted[Math.max(rank, 1) - 1];
}

async function run(url, bodyBytes, sessions, inFlight, warmup, measure) {
  const clients = await Promise.all(Array.from({ length: sessions }, session));
  const phase = async (until, tally) => {
    const worker = async (client) => {
      while (performance.now() < until) {
        const start = performance.now();
        if (await good(client, url, bodyBytes)) tally.latencies.push(performance.now() - start);
        else tally.errors += 1;
      }
    };
    await Promise.all(clients.flatMap((client) => Array.from({ length: inFlight }, () => worker(client))));
  };
  for (const client of clients) await good(client, url, bodyBytes);
  await phase(performance.now() + warmup * 1e3, { latencies: [], errors: 0 });
  const tally = { latencies: [], errors: 0 };
  const cpu = cpuSeconds();
  const threads = threadCpu();
  const start = performance.now();
  await phase(start + measure * 1e3, tally);
  const seconds = (performance.now() - start) / 1e3;
  const elapsedCpu = cpuSeconds() - cpu;
  const elapsedThreads = since(threads, threadCpu());
  tally.latencies.sort((a, b) => a - b);
  return {
    thread_cpu: elapsedThreads,
    requests: tally.latencies.length,
    errors: tally.errors,
    seconds,
    cpu_seconds: elapsedCpu,
    p50_ms: percentileMs(tally.latencies, 50),
    p99_ms: percentileMs(tally.latencies, 99),
  };
}

async function cold(url, bodyBytes) {
  const start = performance.now();
  const ok = await good(await session(), url, bodyBytes);
  return { session_ms: performance.now() - start, errors: ok ? 0 : 1 };
}

async function burst(url, bodyBytes, inFlight) {
  const client = await session();
  const oks = await Promise.all(Array.from({ length: inFlight }, () => good(client, url, bodyBytes)));
  return { errors: oks.filter((ok) => !ok).length };
}

async function idle(url, bodyBytes, count) {
  let errors = 0;
  const first = await session();
  errors += (await good(first, url, bodyBytes)) ? 0 : 1;
  globalThis.gc?.();
  await sleep(SETTLE_MS);
  const baseline = rssKib();
  const held = [];
  for (let i = 0; i < count; i += 1) {
    const client = await session();
    errors += (await good(client, url, bodyBytes)) ? 0 : 1;
    held.push(client);
  }
  globalThis.gc?.();
  await sleep(SETTLE_MS);
  emit({ sessions: count, baseline_kib: baseline, loaded_kib: rssKib(), errors });
  process.stdin.resume();
  await once(process.stdin, "end");
  return held;
}

/** The proxy bench/sites.py routes live pages through, if any; never printed. */
export const PROXY = process.env.BENCH_PROXY || undefined;

/** Writes `<prefix>.head`, the status line and one `name: value` line per header, and `<prefix>.body`. */
export function writePage(prefix, [status, url, headers, body]) {
  const lines = [`${status} ${url}`, ...headers.map(([name, value]) => `${name.toLowerCase()}: ${value}`)];
  writeFileSync(`${prefix}.head`, `${lines.join("\n")}\n`);
  writeFileSync(`${prefix}.body`, body);
}

export async function main(client) {
  const [scenario, url, ca, body, ...rest] = process.argv.slice(2);
  session = () => client.session(ca);
  get = client.get;
  const bodyBytes = Number(body);
  if (scenario === "page") {
    try {
      writePage(ca, await client.page(url));
    } catch (error) {
      console.error(`${error.code ?? error.name}: ${String(error.message).split("\n")[0]}`);
      process.exit(1);
    }
  }
  else if (scenario === "peet") console.log((await client.peet()).replaceAll("\n", ""));
  else if (scenario === "cold") emit(await cold(url, bodyBytes));
  else if (scenario === "burst") emit(await burst(url, bodyBytes, Number(rest[0])));
  else if (scenario === "idle") await idle(url, bodyBytes, Number(rest[0]));
  else if (scenario === "run") emit(await run(url, bodyBytes, ...rest.map(Number)));
  else throw new Error(`unknown scenario ${scenario}`);
  process.exit(0);
}
