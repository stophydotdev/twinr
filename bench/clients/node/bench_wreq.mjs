// wreq-js through createSession and session.fetch. WREQ_JS_DIR names the folder wreq-js is
// installed in; the certificate is trusted through SSL_CERT_FILE, which "defaultPaths" reads.
import { createRequire } from "node:module";

import { PROXY, main } from "./harness.mjs";

const { createSession } = createRequire(`${process.env.WREQ_JS_DIR}/`)("wreq-js");
const PROFILE = { browser: "chrome_149", os: "linux" };

await main({
  session: () => createSession({ ...PROFILE, trustStore: "defaultPaths" }),
  async get(client, url) {
    const response = await client.fetch(url);
    return [response.status, (await response.arrayBuffer()).byteLength];
  },
  async page(url) {
    const response = await (await createSession({ ...PROFILE, timeout: 30_000, proxy: PROXY })).fetch(url);
    const headers = [...response.headers.entries()];
    return [response.status, response.url, headers, Buffer.from(await response.arrayBuffer())];
  },
  async peet() {
    const response = await (await createSession(PROFILE)).fetch("https://tls.peet.ws/api/all");
    return response.text();
  },
});
