import twinr = require("@stophy/twinr");

const session = new twinr.Session({ browser: "chrome", os: "linux" });
const pending: Promise<twinr.Response> = session.request("POST", "https://example.com", { body: "a=1" });
void pending;
// @ts-expect-error a typo in the operating system fails type-checking under require too
new twinr.Session({ browser: "chrome", os: "linus" });
