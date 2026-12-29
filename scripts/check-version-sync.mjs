#!/usr/bin/env node
// 版本同步校验：`--tag vX.Y.Z`（可选）== Cargo.toml [workspace.package].version == Cargo.lock 里每个 pony-vesper-* 包版本。
// 发布 preflight 与 CI 共用这一个真源，避免「改了 Cargo.toml 忘了 lock / tag 写错」的半成品发版。
import { readFileSync, readdirSync } from "node:fs";

function fail(msg) {
  console.error(`::error::${msg}`);
  process.exit(1);
}

const tagIdx = process.argv.indexOf("--tag");
const tag = tagIdx === -1 ? "" : (process.argv[tagIdx + 1] ?? "");
const cargo = readFileSync("Cargo.toml", "utf8");
const ws = /\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"/m.exec(cargo)?.[1];
if (!ws) fail("Cargo.toml 缺 [workspace.package].version");
const names = readdirSync("crates", { withFileTypes: true })
  .filter((d) => d.isDirectory())
  .map((d) => d.name);
if (names.length === 0) fail("crates/ 下没有包");
const lock = readFileSync("Cargo.lock", "utf8");
for (const name of names) {
  const m = new RegExp(`name = "${name}"\\nversion = "([^"]+)"`).exec(lock);
  if (!m) fail(`Cargo.lock 缺 ${name}`);
  if (m[1] !== ws) fail(`${name} 的 Cargo.lock 版本 ${m[1]} != workspace ${ws}`);
}
if (tag && tag !== `v${ws}`) fail(`tag ${tag} 与 workspace 版本 v${ws} 不一致`);
console.log(`version sync ok: v${ws} (${names.length} crates)`);
