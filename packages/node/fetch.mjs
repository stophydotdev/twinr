import { createRequire } from "node:module";

export const { createFetch, fetch } = createRequire(import.meta.url)("./fetch.js");
