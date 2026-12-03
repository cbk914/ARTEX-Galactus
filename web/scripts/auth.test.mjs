import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const output = ts.transpileModule(readFileSync(new URL("../src/lib/auth.ts", import.meta.url), "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

test("legacy browser token is removed and offered for one-time cookie migration", async () => {
  const storage = new Map([["artex_token", "legacy.synthetic.token"]]);
  const requests = [];
  const exports = {};
  vm.runInNewContext(output, {
    exports,
    process: { env: {} },
    window: {},
    localStorage: {
      getItem: (key) => storage.get(key) ?? null,
      removeItem: (key) => storage.delete(key),
    },
    fetch: async (url, init) => {
      requests.push({ url, init });
      return { ok: true };
    },
  });
  await exports.migrateLegacySession();
  await exports.migrateLegacySession();
  assert.equal(storage.has("artex_token"), false);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, "/api/auth/migrate");
  assert.equal(requests[0].init.credentials, "same-origin");
  assert.equal(requests[0].init.headers.Authorization, "Bearer legacy.synthetic.token");
  assert.equal(requests[0].init.headers["X-ARTEX-Browser-Session"], "1");
});

test("current browser identity does not read a JavaScript session token", () => {
  const exports = {};
  vm.runInNewContext(output, { exports, process: { env: {} } });
  assert.equal(exports.auth.getCurrentUser().username, "ARTEX");
  assert.equal("getToken" in exports.auth, false);
  assert.equal("setToken" in exports.auth, false);
});
