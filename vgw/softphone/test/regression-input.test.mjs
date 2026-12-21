import assert from "node:assert/strict";
import { link, mkdtemp, open, rename, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { bounded } from "./regression-ari-once.mjs";

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), "vgw-input-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return join(dir, "input");
}

test("bounded input accepts exact bytes and rejects empty or oversized files", async (t) => {
  const path = await fixture(t);
  const bytes = Buffer.from([0, 1, 255]);
  await writeFile(path, bytes);
  assert.deepEqual(await bounded(path, bytes.length), bytes);
  await assert.rejects(bounded(path, bytes.length - 1), /invalid regression input/);
  await writeFile(path, "");
  await assert.rejects(bounded(path, 8), /invalid regression input/);
});

test("bounded input refuses symlinks, hard links and directories", async (t) => {
  const path = await fixture(t);
  await writeFile(path, "ok");
  await symlink(path, path + ".sym");
  await assert.rejects(bounded(path + ".sym", 8), { code: "ELOOP" });
  await link(path, path + ".hard");
  await assert.rejects(bounded(path, 8), /invalid regression input/);
  await assert.rejects(bounded(dirname(path), 8192), /invalid regression input/);
});

test("bounded input rejects replacement between validation and read", async (t) => {
  const path = await fixture(t);
  await writeFile(path, "first");
  await writeFile(path + ".next", "other");
  // Interpose exactly once on the real handle, without a timing-dependent race.
  const probe = await open(path, "r");
  const prototype = Object.getPrototypeOf(probe);
  await probe.close();
  const stat = prototype.stat;
  t.mock.method(prototype, "stat", async function (options) {
    const snapshot = await stat.call(this, options);
    await rename(path + ".next", path);
    return snapshot;
  }, { times: 1 });
  await assert.rejects(bounded(path, 5), /regression input changed/);
  assert.equal((await bounded(path, 5)).toString(), "other");
});
