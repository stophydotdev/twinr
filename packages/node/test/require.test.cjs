const assert = require("node:assert/strict");
const { test } = require("node:test");

test("require and import load the same classes", async () => {
  const required = require("..");
  const imported = await import("../index.mjs");
  assert.equal(required.Session, imported.Session);
  assert.equal(required.NoProfileError, imported.NoProfileError);
  assert.deepEqual(Object.keys(required).sort(), Object.keys(imported).filter((name) => name !== "default").sort());
});
