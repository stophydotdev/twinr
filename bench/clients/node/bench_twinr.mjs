// twinr's Node package, packages/node, built with `npm run build` there.
import { readFileSync } from "node:fs";

import { Session } from "../../../packages/node/index.mjs";
import { PROXY, main } from "./harness.mjs";

const PROFILE = { browser: "chrome", os: "linux" };
let ca;

await main({
  session(caPath) {
    ca ??= readFileSync(caPath);
    return new Session({ ...PROFILE, ca, allowPrivateAddresses: true });
  },
  async get(client, url) {
    const page = await client.get(url);
    return [page.status, page.body.length];
  },
  async page(url) {
    const page = await new Session({ ...PROFILE, proxy: PROXY }).get(url);
    return [page.status, page.url, page.headers, page.body];
  },
  async peet() {
    return (await new Session(PROFILE).get("https://tls.peet.ws/api/all")).text();
  },
});
