import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";

import {
  ConflictError,
  HintMemory,
  InvalidProxyError,
  NoProfileError,
  PrivateAddressError,
  ProxyRefusedError,
  Session,
  TwinrError,
  UnsupportedSchemeError,
  UserAgentError,
} from "../index.mjs";
import { NEWEST_CHROME, h2Server, http1Server, socksServer } from "./server.mjs";

const seen = [];
let server;

before(async () => {
  server = await h2Server((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      seen.push({ path: request.url, method: request.method, headers: request.headers, body: Buffer.concat(chunks).toString() });
      if (request.url === "/challenge") {
        response.writeHead(403, { "cf-mitigated": "challenge", "content-type": "text/html" });
        response.end("<html><title>Just a moment...</title></html>");
      } else if (request.url === "/hinted") {
        const hints = "sec-ch-ua-arch, sec-ch-ua-bitness";
        response.writeHead(200, { "accept-ch": hints, "critical-ch": hints });
        response.end("hinted");
      } else if (request.url === "/shift-jis") {
        response.writeHead(200, { "content-type": "text/html; charset=shift_jis" });
        response.end(Buffer.from([0x93, 0xfa, 0x96, 0x7b, 0x8c, 0xea]));
      } else if (request.url === "/iso-2022-kr") {
        response.writeHead(200, { "content-type": "text/html; charset=iso-2022-kr" });
        response.end("<html>hello</html>");
      } else if (request.url === "/slow-down") {
        response.writeHead(429, { "retry-after": "7" });
        response.end();
      } else {
        response.writeHead(200, { "content-type": "text/html", "x-twinr": "yes" });
        response.end("<html><body><h1>hello, browser</h1></body></html>");
      }
    });
  });
});

after(() => server.close());

const chromeAgent = (major) =>
  `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36`;

const session = (options = {}) =>
  new Session({ browser: "chrome", os: "linux", ca: server.ca, allowPrivateAddresses: true, ...options });

describe("Session", () => {
  test("gets a page as the newest chrome on linux with an ok verdict", async () => {
    const page = await session().get(`${server.url}/page`);
    assert.equal(page.status, 200);
    assert.equal(page.url, `${server.url}/page`);
    assert.ok(page.text());
    assert.deepEqual(page.verdict, { kind: "ok" });
    assert.equal(page.text(), "<html><body><h1>hello, browser</h1></body></html>");
    assert.ok(Buffer.isBuffer(page.body));
    const japanese = await session().get(`${server.url}/shift-jis`);
    assert.equal(japanese.text(), "日本語");
    const korean = await session().get(`${server.url}/iso-2022-kr`);
    assert.throws(() => new TextDecoder("iso-2022-kr"), RangeError);
    assert.equal(korean.text(), "�");
    assert.equal(page.body, page.body);
    assert.equal(page.header("X-Twinr"), "yes");
    assert.ok(page.headers.some(([name, value]) => name === "content-type" && value === "text/html"));
    const sent = seen.at(-1).headers;
    assert.match(sent["user-agent"], new RegExp(`X11; Linux x86_64.*Chrome/${NEWEST_CHROME}\\.`));
    assert.equal(sent["sec-ch-ua-platform"], '"Linux"');
  });

  test("a browser's user agent and userAgentData pick its persona", async () => {
    const userAgentData = { brands: ["Google Chrome", "Chromium"].map((brand) => ({ brand, version: `${NEWEST_CHROME}` })), mobile: false, platform: "Linux" };
    const options = { browser: undefined, os: undefined, userAgent: chromeAgent(NEWEST_CHROME), userAgentData };
    await session(options).get(`${server.url}/page`);
    const fromAgent = seen.at(-1).headers;
    await session().get(`${server.url}/page`);
    assert.deepEqual(fromAgent, seen.at(-1).headers);
    assert.equal(fromAgent["user-agent"], chromeAgent(NEWEST_CHROME));
    session({ ...options, userAgentData: JSON.stringify(userAgentData), userAgentHints: { "sec-ch-ua-mobile": "?0" } });
  });

  test("a session sharing a HintMemory sends the hints an origin asked an earlier one for", async () => {
    const hintMemory = new HintMemory();
    const before = seen.length;
    await session({ hintMemory }).get(`${server.url}/hinted`);
    assert.equal(seen.length - before, 2);
    assert.equal(seen.at(-2).headers["sec-ch-ua-arch"], undefined);
    assert.equal(hintMemory.size, 1);
    const page = await session({ hintMemory }).get(`${server.url}/hinted`);
    assert.equal(page.status, 200);
    assert.equal(seen.length - before, 3);
    assert.equal(seen.at(-1).headers["sec-ch-ua-arch"], '"x86"');
    assert.equal(seen.at(-1).headers["sec-ch-ua-bitness"], '"64"');
  });

  test("firefox sends its user agent and no client hints", async () => {
    await session({ browser: "firefox" }).get(`${server.url}/page`);
    const sent = seen.at(-1).headers;
    assert.match(sent["user-agent"], /X11; Linux x86_64; rv:\d+\.0\) Gecko\/20100101 Firefox\//);
    assert.deepEqual(Object.keys(sent).filter((name) => name.startsWith("sec-ch-ua")), []);
  });

  test("an older version and a locale change what goes out", async () => {
    await session({ version: 155, locale: "de-DE" }).get(`${server.url}/page`);
    const sent = seen.at(-1).headers;
    assert.match(sent["user-agent"], /Chrome\/155\./);
    assert.match(sent["accept-language"], /^de-DE,de;q=0\.9/);
  });

  test("a cloudflare challenge is walled", async () => {
    const page = await session().get(`${server.url}/challenge`);
    assert.equal(page.status, 403);
    assert.deepEqual(page.verdict, { kind: "walled", vendor: "cloudflare", signal: "cf-mitigated" });
  });

  test("a 429 is throttled with retry-after in seconds", async () => {
    const page = await session().get(`${server.url}/slow-down`);
    assert.deepEqual(page.verdict, { kind: "throttled", retryAfter: 7 });
  });

  test("request sends the method, headers and body", async () => {
    const page = await session().request("POST", `${server.url}/form`, {
      headers: { "x-form": "1" },
      body: "a=1&b=2",
    });
    assert.equal(page.status, 200);
    const { method, headers, body } = seen.at(-1);
    assert.equal(method, "POST");
    assert.equal(headers["x-form"], "1");
    assert.equal(headers["content-length"], "7");
    assert.equal(body, "a=1&b=2");
  });

  test("concurrent responses and errors reach their own promises across sessions", async () => {
    const clients = [session(), session()];
    const requests = Array.from({ length: 64 }, (_, index) => {
      const client = clients[index % clients.length];
      if (index % 3 === 0) {
        return assert.rejects(client.get(`ftp://localhost/${index}`), UnsupportedSchemeError);
      }
      const url = `${server.url}/${index}`;
      return client.get(url).then((page) => {
        assert.equal(page.url, url);
        assert.equal(page.status, 200);
      });
    });
    await Promise.all(requests);
  });

  test("64 requests in flight on one session all succeed", async () => {
    const client = session();
    const pages = await Promise.all(Array.from({ length: 64 }, () => client.get(`${server.url}/page`)));
    assert.ok(pages.every((page) => page.status === 200 && page.body.length === 49));
  });
});

describe("errors", () => {
  test("a version twinr does not bundle throws NoProfileError with the range", () => {
    assert.throws(
      () => session({ version: 99 }),
      (error) => {
        assert.ok(error instanceof NoProfileError);
        assert.ok(error instanceof TwinrError);
        assert.equal(error.name, "NoProfileError");
        assert.equal(error.code, "NoProfile");
        assert.equal(error.browser, "chrome");
        assert.equal(error.os, "linux");
        assert.equal(error.version, 99);
        assert.equal(error.oldest, 155);
        assert.equal(error.newest, NEWEST_CHROME);
        assert.equal(error.message, `no chrome 99 on linux; twinr has chrome on linux 155 to ${NEWEST_CHROME}`);
        return true;
      },
    );
  });

  test("a resolve pin is dialed without DNS and still passes the private-address check", async () => {
    const resolve = { localhost: ["127.0.0.1"] };
    assert.equal((await session({ resolve }).get(`${server.url}/page`)).status, 200);
    const guarded = new Session({ browser: "chrome", os: "linux", ca: server.ca, resolve });
    await assert.rejects(guarded.get(`${server.url}/page`), PrivateAddressError);
    assert.throws(() => session({ resolve: { localhost: ["not an address"] } }), /resolve: localhost needs IP addresses/);
  });

  test("a user agent no persona sends throws UserAgentError with its reason", () => {
    const yandex = `${chromeAgent(NEWEST_CHROME)} YaBrowser/25.0.0.0`;
    assert.throws(
      () => new Session({ userAgent: yandex }),
      (error) => {
        assert.ok(error instanceof UserAgentError);
        assert.equal(error.code, "UserAgent");
        assert.equal(error.reason, "derived");
        assert.equal(error.product, "YaBrowser");
        assert.equal(error.base, "chrome");
        return true;
      },
    );
    assert.throws(() => new Session({ userAgent: chromeAgent(99) }), NoProfileError);
    const hinted = { userAgent: chromeAgent(NEWEST_CHROME), userAgentHints: { "sec-ch-ua-mobile": "?1" } };
    assert.throws(() => new Session(hinted), (error) => error.reason === "mobile");
    assert.throws(() => new Session({ userAgent: chromeAgent(NEWEST_CHROME), browser: "chrome", os: "linux" }), ConflictError);
  });

  test("a private host rejects with PrivateAddressError unless the session allows it", async () => {
    const guarded = new Session({ browser: "chrome", os: "linux", ca: server.ca });
    await assert.rejects(guarded.get(`${server.url}/`), (error) => {
      assert.ok(error instanceof PrivateAddressError);
      assert.equal(error.code, "PrivateAddress");
      assert.equal(error.host, "localhost");
      return true;
    });
  });

  test("a server that picks HTTP/1.1 is answered over HTTP/1.1", async () => {
    const old = await http1Server();
    try {
      const page = await session({ ca: old.ca }).get(`${old.url}/`);
      assert.equal(page.status, 200);
      assert.equal(page.text(), "old");
    } finally {
      old.close();
    }
  });

  test("a version that is not a whole number is a TypeError", () => {
    assert.throws(() => session({ version: 159.5 }), TypeError);
  });

  test("an unknown browser is a TypeError from the binding, before any twinr error", () => {
    assert.throws(() => new Session({ browser: "chrom", os: "linux" }), (error) => !(error instanceof TwinrError));
  });

  test("goes through a socks5h proxy with a login, and a wrong login is refused", async (t) => {
    const port = Number(new URL(server.url).port);
    const socks = await socksServer(port, "alice", "s3cret");
    t.after(socks.close);
    const page = await session({ proxy: `socks5h://alice:s3cret@127.0.0.1:${socks.port}` }).get(`${server.url}/socks`);
    assert.equal(page.status, 200);
    assert.deepEqual(socks.asked, [`localhost:${port}`]);
    const wrong = session({ proxy: `socks5h://alice:nope@127.0.0.1:${socks.port}` });
    await assert.rejects(wrong.get(`${server.url}/socks`), (error) => error instanceof ProxyRefusedError && error.status === 407);
  });

  test("a proxy twinr cannot use throws InvalidProxyError", () => {
    assert.throws(() => session({ proxy: "ftp://127.0.0.1:1" }), InvalidProxyError);
  });
});
