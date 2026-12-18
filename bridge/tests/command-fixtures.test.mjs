import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import {
  didMutate, mutationOutcome, verificationKind, workspaceWrite,
} from "../home/tea/config/dsh/jev-bridge.mjs";

const root = new URL("../../", import.meta.url);
const fixtures = JSON.parse(readFileSync(new URL("tests/command-fixtures.json", root), "utf8"));

test("shared command fixtures match the bridge classifier", () => {
  assert.equal(fixtures.schema, "jev-command-fixtures/1");
  assert.ok(fixtures.cases.length >= 30);
  const previous = process.env.DSH_TUI_WORKSPACE_TARGET;
  process.env.DSH_TUI_WORKSPACE_TARGET = "/tmp/jev-command-fixtures";
  try {
    for (const item of fixtures.cases) {
      assert.equal(
        didMutate({ name: "bash" }, item.command),
        item.mutating,
        `case ${item.id} mutation: ${item.command}`,
      );
      assert.equal(
        verificationKind(item.command, 0) !== null,
        item.verifier,
        `case ${item.id} verifier: ${item.command}`,
      );
      const mutation = mutationOutcome({
        name: "bash", command: item.command, exitCode: 0, isError: false,
      });
      assert.equal(
        workspaceWrite("bash", {
          tool: "bash", command: item.command, exit_code: 0, mutation,
        }),
        item.workspace_write,
        `case ${item.id} workspace write: ${item.command}`,
      );
    }
  } finally {
    if (previous == null) delete process.env.DSH_TUI_WORKSPACE_TARGET;
    else process.env.DSH_TUI_WORKSPACE_TARGET = previous;
  }
});
