# twinr for Node.js

This is the Node.js package, `@stophy/twinr`, for ESM and CommonJS. It is not on npm yet: build it with `cargo xtask boringssl` at the repository root, then `npm install && npm run build` here. `browser` and `os` are typed from the profiles bundled, so a typo fails type-checking.

```ts
import { Session, TwinrError } from "@stophy/twinr";

const session = new Session({
  browser: "chrome",
  os: "linux",
  version: 159, // leave it out for the newest
  locale: "de-DE",
  proxy: "http://user:pass@de.proxy.example:8000",
});

const page = await session.get("https://example.com");
switch (page.verdict.kind) {
  case "walled":
    console.log(page.verdict.vendor, page.verdict.signal);
    break;
  case "throttled":
    console.log(`retry in ${page.verdict.retryAfter} s`);
    break;
}
console.log(page.status, page.text());
```

Errors are classes named for each `twinr::Error` variant, such as `NoProfileError`, all extending `TwinrError` with the variant's name in `code`.

See the [repository](https://github.com/stophydotdev/twinr) for what twinr matches and what it does not.
