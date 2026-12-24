import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { classifyCheckInvocation } from "../witness-verifier.mjs";

const fixtures = JSON.parse(readFileSync(new URL("../../tests/check-fixtures.json", import.meta.url), "utf8"));

test("structured check fixtures keep verification scopes aligned", () => {
  assert.equal(fixtures.schema, "witness-check-fixtures/1");
  assert.ok(Array.isArray(fixtures.cases) && fixtures.cases.length > 0);
  for (const fixture of fixtures.cases) {
    const classified = classifyCheckInvocation({
      program: fixture.program,
      args: fixture.args,
      workdir: fixture.workdir,
      workspace: fixture.workspace,
    });
    assert.ok(classified && typeof classified === "object", fixture.id);
    assert.equal(classified.verifier_kind, fixture.verifier_kind, fixture.id);
    assert.equal(classified.verification_scope, fixture.verification_scope, fixture.id);
    assert.equal(classified.proof_eligible, fixture.proof_eligible, fixture.id);
    assert.equal(classified.eligibility_reason, fixture.eligibility_reason, fixture.id);
    assert.equal(classified.may_mutate, fixture.may_mutate, fixture.id);
    assert.equal(classified.test_runner, fixture.test_runner, fixture.id);
  }
});

test("fixture classifications preserve representative structured behavior", () => {
  const byId = new Map(fixtures.cases.map((item) => [item.id, item]));
  const classifyFixture = (id) => {
    const fixture = byId.get(id);
    assert.ok(fixture, `missing fixture ${id}`);
    return classifyCheckInvocation({
      program: fixture.program,
      args: fixture.args,
      workdir: fixture.workdir,
      workspace: fixture.workspace,
    });
  };
  const full = classifyFixture("cargo-test-full");
  assert.equal(full.verifier_kind, "test");
  assert.equal(full.verification_scope, "full");
  assert.equal(full.proof_eligible, true);
  assert.equal(full.may_mutate, false);
  const filtered = classifyFixture("cargo-test-package");
  assert.equal(filtered.verification_scope, "filtered");
  assert.equal(filtered.may_mutate, false);
  const nodeTest = classifyFixture("node-test");
  assert.equal(nodeTest.verifier_kind, "test");
  assert.equal(nodeTest.test_runner, "node_test");
  const gitConfig = classifyFixture("git-c-config-diff-check");
  assert.equal(gitConfig.eligibility_reason, "external_scope");
  assert.equal(gitConfig.may_mutate, true);
  const execPath = classifyFixture("git-exec-path-diff-check");
  assert.equal(execPath.eligibility_reason, "external_scope");
  assert.equal(execPath.may_mutate, true);
});
