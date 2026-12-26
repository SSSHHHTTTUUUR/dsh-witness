// Staged Witness supervisor for dsh-witness. No npm imports. API keys stay in witness-proxy.
// scripts/witness-dsh-patch.mjs mounts this file once as the top-level witness-bridge row.
//
// Per-turn judging is off in witness-proxy by default; this bridge exposes the
// discrete decision tools instead. The staged decision tools (witness_triage,
// witness_requirements, witness_plan_review, witness_course_check, witness_reaim) are always
// registered with a conditional when(): it awaits the newest config fetch and
// exposes them only for workflow_mode staged or advisory. witness_consult and the
// document tools (witness_text_review, witness_anti_slop) follow the response, with
// plugin defaults (consult on, docs off) when the boot config is unavailable.
//
// dsh 0.2.2-rc.5, read from the installed @deepseek-ai packages:
//   ctx.tools.register(definition, { when }) -> disposer
//   ctx.tools.guard(fn) and the tools/pre-execute waterfall (not calling next owns the decision)
//   tools/post-execute may return additionalContexts
//   agent/turn-stopping receives { turn, signal, agent }. steer() splices a
//     next-step message, and the driver continues when that queue is non-empty.
//     agent/pre-step runs before the model call, so it cannot revive a turn
//     that has already decided to stop.
//   llm-pi-ai/request-headers can stamp the worker request. Requests with a
//     purpose (session-title, compaction) stay unscoped.
//   The registry requires agent.id === session.id. Both scope headers are
//     sent when the id matches the proxy grammar. An invalid id is omitted
//     rather than failing the worker request.
//   ctx.commands.register({ name, description, input, handler }) for /witness.
//     The handler receives { rawInput, agent }.

import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  applyAddressableMutation, clipExcerpt, compactObligations, enableDiagnostic,
  normalizeEvidence, normalizeRequirements, planChangedSignificantly, planSignature,
  isPythonInvocation, isReadOnlyPythonCommand, precheckDiagnostic, readDiagnostic, recordEvidence,
  rememberVerdict, removeDiagnostic, saveDiagnostic, selectAddressableEvidence, selectEvidence,
  serializeWireEvidence, WIRE_LIMITS,
} from "./witness-evidence.mjs";
import { createProgressDetector } from "./witness-progress.mjs";
import { createCheckRuntime } from "./witness-check.mjs";
import { checkInvocationMetadata, classifyCheckInvocation, createTestOutcomeTracker, shadowTestOutcome } from "./witness-verifier.mjs";
import { createHash, randomUUID } from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import { closeSync, constants, fsyncSync, lstatSync, openSync, readFileSync, realpathSync, unlinkSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { posix as posixPath } from "node:path";

export const name = "witness-bridge";
export function classifyAnchorEvidence(selected) {
  const confirmed = [];
  const deadEnds = [];
  for (const entry of selected || []) {
    if (!entry) continue;
    const status = String(entry.status || "");
    if (status === "verified" || (entry.ok === true && !status)) {
      confirmed.push(entry);
    } else if (status === "failed" ||
        (!entry.ok && !["stale", "not_applicable", "unavailable"].includes(status))) {
      deadEnds.push(entry);
    }
  }
  return { confirmed, deadEnds };
}
export const inject = ["tools", "commands"];
export const BRIDGE_VERSION = "0.4.1";
function readRevisionFile(url) {
  try {
    const info = lstatSync(url);
    if (!info.isFile() || (info.mode & 0o022) !== 0) return null;
    const line = readFileSync(url, "utf8").trim().split(/\r?\n/, 1)[0]?.trim();
    return line || null;
  } catch {
    return null;
  }
}

export function detectRevision(moduleUrl = import.meta.url, env = process.env) {
  const environment = env.DSH_WITNESS_BRIDGE_REVISION || env.WITNESS_BRIDGE_REVISION;
  if (environment && environment.trim()) return environment.trim().split(/\r?\n/, 1)[0].trim();
  const sibling = readRevisionFile(new URL("./revision", moduleUrl));
  if (sibling) return sibling;
  try {
    const root = fileURLToPath(new URL("../", moduleUrl));
    const git = (args) => execFileSync("git", ["-C", root, ...args], {
      encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    const head = git(["rev-parse", "--short", "HEAD"]);
    if (!head) return "unknown";
    const dirty = git(["status", "--porcelain", "--untracked-files=no"]);
    return dirty ? `${head}-dirty` : head;
  } catch {
    return "unknown";
  }
}

export const BRIDGE_REVISION = detectRevision();

const TIMEOUT_MS = 2500;
// Fire-and-forget denial audit posts must never hold a guarded call.
const DENY_LOG_TIMEOUT_MS = 1000;
const scopeStore = new AsyncLocalStorage();
// Keep registrations stable across apply() calls on the same context. Only
// the newest GET /witness/config can update the flags used during discovery.
const registrationStores = new WeakMap();
const SCOPE_TOKEN = /^[A-Za-z0-9._-]{1,128}$/;
// The witness_* decision tools wait on a model call inside witness-proxy; the hook
// routes above stay fast and keep the short budget.
const MODEL_TIMEOUT_MS = 30_000;
const EDIT_TOOLS = new Set(["edit", "write", "apply_patch", "applypatch", "notebookedit",
  "str_replace_editor", "str_replace_based_edit_tool"]);
const WRITE_NAME = /(?:^|[_-])(?:write|edit|create|delete|remove|move|rename|patch|insert|append|replace)(?:$|[_-])/;
const READ_ONLY_TOOLS = new Set([
  "todo_write", "exit_plan_mode", "ask_user_question", "job_output", "job_list", "job_kill",
  "read", "readfile", "read_file", "readmultiplefiles", "read_multiple_files", "read_image",
  "glob", "grep", "web_fetch", "web_search", "memory_search", "memory_get", "list_agents",
  "send_message", "wait_agent", "get_goal", "create_goal", "update_goal", "present", "skill",
  "read_url", "fetch_url", "list_files", "list_directory", "search_files", "find_files",
  "get_file_metadata", "stat", "ls", "view", "inspect", "query", "describe", "show",
]);
const READ_ONLY_NAME = /(?:^|[_-])(?:read|reader|get|list|search|query|inspect|view|find|glob|grep|fetch|status|describe|show|stat|exists|check)(?:$|[_-])/;
// Carried on replayed background completions without ever entering the JSON
// body sent to witness-proxy.
const JOB_START_EPOCH = Symbol("jevJobStartEpoch");

function writeLikeName(name) {
  return !["todo_write", "exit_plan_mode"].includes(name) && WRITE_NAME.test(name);
}

function readOnlyToolName(name) {
  if (READ_ONLY_TOOLS.has(name)) return true;
  if (writeLikeName(name)) return false;
  return READ_ONLY_NAME.test(name);
}
// DSH puts the stable machine code on result.error.info.code. These are the
// failures that prove no write happened: pre-dispatch refusal and edit/patch
// validation that rejects the request before touching the file.
const PRE_WRITE_EDIT_CODES = new Set(["FS_EDIT_NOT_FOUND", "FS_AMBIGUOUS_EDIT"]);
const FS_SEARCH_TOOLS = new Set([
  ...EDIT_TOOLS,
  "read",
  "readfile",
  "read_file",
  "readmultiplefiles",
  "read_image",
  "glob",
  "grep",
  "rg",
  "find",
  "ls",
  "list",
  "list_files",
  "view",
]);

export function apply(ctx, config) {
  const base = String(config?.baseURL || "").replace(/\/$/, "");
  // Per-session capability for /witness/control. Empty when the deployment does
  // not configure one (the proxy then keeps its legacy open behavior).
  const controlToken = String(config?.controlToken || "");
  const remindersOn = config?.verificationReminders !== false;
  const verification = new WeakMap();
  const pending = new Map();
  // Workspace mutation epochs per agent and the epoch captured when a tool
  // call was dispatched. A non-mutating result that finishes after a later
  // mutation may have observed the old workspace and is marked stale.
  const mutationEpochs = new WeakMap();
  const dispatchEpochs = new WeakMap();
  const epochOf = (agent) => (agent && mutationEpochs.get(agent)) || 0;
  const bumpEpoch = (agent) => {
    if (agent) mutationEpochs.set(agent, epochOf(agent) + 1);
  };
  const pendingKey = (exec) => {
    const callId = exec?.callId == null ? null : String(exec.callId);
    if (callId === null) return null;
    const agentId = typeof exec?.agent?.id === "string" ? exec.agent.id : "";
    return agentId ? `${agentId}\0${callId}` : callId;
  };
  const awaitingDispatch = new WeakSet();
  // Background bash launches return a job id immediately; their verifier or
  // mutating command must be replayed when job_output shows the real exit
  // status, otherwise /witness/post-execute only sees a null exit code.
  const backgroundJobs = new Map();
  const backgroundJobsCap = 64;

  // Keep registrations stable across apply() calls on the same context. Only
  // the newest GET /witness/config can update the flags used during discovery,
  // the approval-assist listener, and the assist grant bookkeeping.
  let registration = registrationStores.get(ctx);
  if (!registration) {
    registration = {
      names: new Set(),
      generation: 0,
      inFlight: null,
      config: null,
      fallback: null,
      // Approval assist (design C1): the pending-call map anti-forgery
      // ledger and the per-agent runtime grant counters live here so every
      // apply() on this context shares one coherent view.
      pendingCalls: new Map(),
      grants: new Map(),
      approvalDisposer: null,
      approvalFlags: null,
      pinnedByScope: new Map(),
      deliveryByTask: new Map(),
      expectedAcceptanceMode: null,
      runId: null,
      expectRunContract: false,
      configFailed: false,
      failClosedReason: null,
      statusFile: null,
      faultLatched: false,
    };
    registrationStores.set(ctx, registration);
  }
  registration.pinnedByScope = registration.pinnedByScope || new Map();
  registration.deliveryByTask = registration.deliveryByTask || new Map();
  registration.configFailed = false;
  registration.failClosedReason = null;
  registration.statusFile = typeof config?.statusFile === "string" && config.statusFile.startsWith("/")
    ? config.statusFile : null;
  registration.faultLatched = false;
  const rawExpectedMode = config?.expectedAcceptanceMode ?? process.env.DSH_WITNESS_EXPECTED_ACCEPTANCE_MODE;
  if (rawExpectedMode != null && String(rawExpectedMode).trim() !== "") {
    const mode = String(rawExpectedMode).trim();
    if (["off", "shadow", "enforce_explicit"].includes(mode)) {
      registration.expectedAcceptanceMode = mode;
    } else {
      registration.expectedAcceptanceMode = "enforce_explicit";
      registration.configFailed = true;
      registration.failClosedReason = "invalid_expected_acceptance_mode";
    }
  } else {
    registration.expectedAcceptanceMode = null;
  }
  const rawRunId = config?.runId ?? process.env.DSH_WITNESS_RUN_ID;
  if (rawRunId != null && String(rawRunId).trim() !== "") {
    const rid = String(rawRunId).trim();
    if (/^[A-Za-z0-9._-]{1,128}$/.test(rid)) {
      registration.runId = rid;
    } else {
      registration.runId = null;
      if (registration.expectedAcceptanceMode === "enforce_explicit") {
        registration.configFailed = true;
        registration.failClosedReason = "invalid_run_id";
      }
    }
  } else {
    registration.runId = null;
  }
  registration.expectRunContract = config?.hasRunContract === true || process.env.DSH_WITNESS_HAS_RUN_CONTRACT === "1";
  if (registration.expectRunContract && !registration.runId) {
    registration.configFailed = true;
    registration.failClosedReason = registration.failClosedReason || "missing_run_id";
  }
  if (registration.configFailed) {
    recordBridgeFault(registration, registration.failClosedReason);
  }
  registration.base = base;
  // /witness/approval-assess is control-token-protected exactly like the other
  // bridge routes; the answerer lives outside this closure and reads the
  // token through the registration (found by the independent security
  // review — without it the route 403s and the assess path is dead in
  // every real deployment, failing closed to the human answerer).
  registration.controlToken = controlToken;
  registration.initialPolicy = config?.host_policy;
  const configuredMeta = config?.metadata && typeof config.metadata === "object"
    ? config.metadata : {};
  registration.metadata = {
    bridge_version: String(configuredMeta.bridge_version || process.env.DSH_WITNESS_BRIDGE_VERSION || BRIDGE_VERSION),
    bridge_revision: String(configuredMeta.bridge_revision || process.env.DSH_WITNESS_BRIDGE_REVISION || BRIDGE_REVISION),
    model: String(configuredMeta.model || process.env.DSH_WITNESS_MODEL || "unknown"),
    reasoning_effort: String(configuredMeta.reasoning_effort || configuredMeta.effort ||
      process.env.DSH_WITNESS_EFFORT || ""),
    compaction: configuredMeta.compaction && typeof configuredMeta.compaction === "object"
      ? configuredMeta.compaction : null,
    pruner: configuredMeta.pruner && typeof configuredMeta.pruner === "object"
      ? configuredMeta.pruner : null,
    profile: String(configuredMeta.profile || ""),
  };
  const diagnostics = taskDiagnostics(registration);
  const compaction = createCompactionRuntime(registration, controlToken, diagnostics);
  const checkRuntime = createCheckRuntime({
    ctx,
    verifier: { classifyCheckInvocation, createTestOutcomeTracker },
    authorize: (exec, invocation) => {
      const synthetic = {
        name: "run_check",
        arguments: {
          program: invocation?.program,
          args: invocation?.args,
          workdir: invocation?.workdir,
        },
        agent: exec?.agent,
      };
      return localDenyDetail(
        synthetic,
        registration.config?.host_policy ?? registration.initialPolicy,
      );
    },
    getRevision: (agent) => epochOf(agent),
    onStart: diagnostics.checkStarted,
    onAbort: diagnostics.checkAborted,
  });

  // Bridge-local denial audit trail (design A5): fire-and-forget, bounded
  // payload (never argument content), silently dropped when the proxy is
  // unreachable. Only local denials post here; a proxy deny already logged
  // itself on the proxy side.
  const denyLog = (exec, detail) => {
    if (!base || !detail) return;
    const raw = rawArgumentOf(exec);
    const agent = exec?.agent;
    // The /witness/deny-log route is control-token-protected exactly like the
    // other bridge routes; the token rides along or the proxy 403s the
    // post (found by the runtime policy probe against the real proxy).
    const headers = scopeHeadersFromAgent(agent) || {};
    if (controlToken) headers["x-witness-control-token"] = controlToken;
    postJson(
      base,
      "/witness/deny-log",
      {
        // Field names mirror the proxy's strict schema exactly
        // (deny_unknown_fields): session_id/agent_id/argument_bytes, and
        // no extra keys — an unknown field is a 422 and the row is lost.
        session_id: scopeToken(agent?.session?.id || agent?.id || ""),
        agent_id: scopeToken(agent?.id || ""),
        tool: String(exec?.name || ""),
        rule: detail.rule,
        fingerprint: createHash("sha256").update(raw, "utf8").digest("hex"),
        argument_bytes: Buffer.byteLength(raw, "utf8"),
      },
      DENY_LOG_TIMEOUT_MS,
      Object.keys(headers).length ? headers : null,
    );
  };

  if (typeof ctx.tools?.guard === "function") {
    ctx.tools.guard((exec) => {
      const detail = localDenyDetail(exec, registration.config?.host_policy ?? registration.initialPolicy);
      if (detail) denyLog(exec, detail);
      return detail ? detail.message : undefined;
    });
  }

  ctx.on("tools/pre-execute", async (exec, next) => {
    awaitingDispatch.add(exec);
    if (!dispatchEpochs.has(exec)) dispatchEpochs.set(exec, epochOf(exec?.agent));
    rememberPendingCall(registration, exec);
    const denied = localDenyDetail(exec, registration.config?.host_policy ?? registration.initialPolicy);
    if (denied) {
      denyLog(exec, denied);
      return { kind: "deny", reason: denied.message };
    }
    const decision = await next();
    if (!decision || decision.kind !== "allow") return decision;
    if (!base) return decision;
    const checkTool = isCheckTool(exec?.name);
    const checkInvocation = checkTool ? checkInvocationOf(exec) : null;
    const operands = isFsOrSearchTool(exec?.name) ? fsOperands(exec) : [];
    const remote = await postJson(
      base,
      "/witness/pre-execute",
      {
        tool: String(exec?.name || ""),
        command: checkTool ? "" : commandOf(exec),
        paths: checkTool ? [] : operands,
        ...(checkTool ? {
          args: {
            program: checkInvocation.program,
            args: checkInvocation.args,
            workdir: checkInvocation.workdir,
          },
        } : {}),
        workspace: workspaceOf(),
      },
      TIMEOUT_MS,
      scopeHeadersFromAgent(exec?.agent),
    );
    if (!remote) return decision;
    if (remote.action === "deny") {
      return { kind: "deny", reason: textOr(remote.reason, "Blocked by witness-proxy.") };
    }
    const warningKey = pendingKey(exec);
    if (remote.action === "warn" && remote.reason && warningKey !== null) {
      pending.set(warningKey, String(remote.reason));
    }
    return decision;
  });

  ctx.on("tools/execute", (exec, next) => {
    dispatchEpochs.set(exec, epochOf(exec?.agent));
    const before = diagnostics.dispatch(exec);
    awaitingDispatch.delete(exec);
    forgetPendingCall(registration, exec);
    return before ? before.then(() => next()) : next();
  });

  // DSH publishes the final immutable result here after any other plugin
  // has replaced or blocked its content. A denial is also an observation.
  ctx.on("tools/result", diagnostics.observe);

  ctx.on("tools/post-execute", async (exec, result, next) => {
    forgetPendingCall(registration, exec);
    const notes = [];
    const warningKey = pendingKey(exec);
    const stashed = warningKey === null ? undefined : pending.get(warningKey);
    if (warningKey !== null) pending.delete(warningKey);
    if (stashed) notes.push(userNotice(stashed));
    const toolName = String(exec?.name || "");
    const startEpoch = dispatchEpochs.get(exec);
    const epochMismatch = startEpoch !== undefined && !!exec?.agent &&
      startEpoch !== epochOf(exec.agent);
    const resultBody = backgroundJobBody(
      exec, result, backgroundJobs, backgroundJobsCap, awaitingDispatch.delete(exec),
      startEpoch, epochMismatch,
    );
    const mutatingResult = !!resultBody?.mutation && resultBody.mutation !== "unchanged";
    const jobEpoch = resultBody?.[JOB_START_EPOCH];
    const observedEpoch = jobEpoch === undefined ? startEpoch : jobEpoch;
    const stale = observedEpoch !== undefined && !!exec?.agent && observedEpoch !== epochOf(exec.agent) &&
      (!mutatingResult || !!mixedChecks(resultBody.command || "")?.tail.length);
    if (mutatingResult) bumpEpoch(exec.agent);
    const downstream = await next();
    compaction.observeTool(exec, result, resultBody, stale);
    if (mutatingResult) {
      // A verifier started earlier cannot validate a later mutation even if
      // its exit code is collected after that mutation.
      for (const [id, job] of backgroundJobs) {
        if (job.agent === exec.agent && job.verifier) backgroundJobs.delete(id);
      }
    }
    if (remindersOn && resultBody && exec?.agent && (!stale || mutatingResult)) {
      const current = verification.get(exec.agent) || freshVerification();
      const checkCommand = isCheckTool(resultBody.tool)
        ? normalizedCheckInvocation(result?.value?.normalized_invocation, {
          program: resultBody.program,
          args: resultBody.args,
        })
        : resultBody.command;
      verification.set(
        exec.agent,
        noteToolOutcome(current, {
          name: resultBody.tool,
          command: checkCommand,
          exitCode: stale ? null : resultBody.exit_code,
          mutation: resultBody.mutation,
          checkId: resultBody.check_id,
          checkStatus: resultBody.check_status,
          checkScope: resultBody.check_scope,
          proofEligible: resultBody.proof_eligible,
          zeroTests: resultBody.zero_tests,
          processSpawned: resultBody.process_spawned,
          cleanupIncomplete: result?.value?.cleanup_incomplete === true,
          verifierKind: result?.value?.verifier_kind,
          checkSeq: resultBody.check_seq,
          freshness: stale || resultBody.stale ? "stale" : "fresh",
          authorization: result?.value?.authorization,
          signal: resultBody.signal,
          checkProgram: resultBody.program,
          checkArgs: resultBody.args,
        }),
      );
    }
    if (base && !toolName.startsWith("witness_") && resultBody) {
      const remote = await postJson(
        base,
        "/witness/post-execute",
        stale ? { ...resultBody, stale: true } : resultBody,
        TIMEOUT_MS,
        scopeHeadersFromAgent(exec?.agent),
      );
      if (remote?.steer) notes.push(userNotice(remote.steer));
    }
    if (notes.length === 0 || !downstream || typeof downstream !== "object") {
      return downstream;
    }
    const extra = Array.isArray(downstream.additionalContexts)
      ? downstream.additionalContexts
      : [];
    return { ...downstream, additionalContexts: notes.concat(extra) };
  });

  if (typeof ctx.tools?.register === "function") {
    registration.fallback = {
      enable_consult_tool: config?.enable_consult_tool !== false,
      enable_doc_tools: config?.enable_doc_tools === true,
    };
    // Structured checks are part of every workflow profile: they are
    // registered unconditionally so the first model request already sees
    // run_check/read_check_log/witness_goals before any /witness/config response.
    for (const definition of [
      checkRuntime.runCheckTool,
      checkRuntime.readCheckLogTool,
      goalsTool(base, controlToken, diagnostics),
    ]) {
      if (!definition || !definition.name || registration.names.has(definition.name)) continue;
      try {
        ctx.tools.register(definition);
        registration.names.add(definition.name);
      } catch (error) {
        bridgeWarning(ctx, `Could not register tool ${definition.name}: ${error?.message || String(error)}. Check the bridge row and tool name.`);
      }
    }

    // DSH snapshots registered definitions before evaluating conditions.
    // Register the whole catalog up front and await the config inside when().
    const staged = (flags) => ["staged", "advisory", "experimental-review"].includes(flags?.workflow_mode);
    const catalog = [
      ...diagnostics.tools.map((definition) => [definition, diagnostics.enabled]),
      [consultTool(base), (flags) => flags.enable_consult_tool],
      [textReviewTool(base), (flags) => flags.enable_doc_tools],
      [antiSlopTool(base), (flags) => flags.enable_doc_tools],
      ...[triageTool(base), requirementsTool(base), planReviewTool(base), courseCheckTool(base), reaimTool(base)]
        .map((definition) => [definition, staged]),
    ];
    for (const [definition, enabled] of catalog) {
      const { name } = definition;
      if (registration.names.has(name)) continue;
      try {
        ctx.tools.register(definition, {
          when: async ({ signal } = {}) => {
            if (!(await waitForConfig(registration, signal))) return false;
            return enabled({ ...registration.fallback, ...registration.config });
          },
        });
        registration.names.add(name);
      } catch (error) {
        bridgeWarning(ctx, `Could not register tool ${name}: ${error?.message || String(error)}. Check the bridge row and tool name.`);
      }
    }
    if (base) {
      const generation = ++registration.generation;
      registration.inFlight = loadToolConfig(base, registration.metadata).then(
        (remote) => {
          if (generation === registration.generation) {
            registration.config = { ...registration.config, ...remote };
            if (registration.expectedAcceptanceMode === "enforce_explicit") {
              if (remote.acceptance_mode !== "enforce_explicit") {
                registration.configFailed = true;
                registration.failClosedReason = "acceptance_mode_mismatch";
                recordBridgeFault(registration, registration.failClosedReason);
                bridgeWarning(ctx, `GET /witness/config returned acceptance_mode=${remote.acceptance_mode || "missing"}, expected enforce_explicit; failing closed.`);
              } else if (registration.expectRunContract && remote.run_id !== registration.runId) {
                registration.configFailed = true;
                registration.failClosedReason = "run_id_mismatch";
                recordBridgeFault(registration, registration.failClosedReason);
                bridgeWarning(ctx, `GET /witness/config run_id mismatch; failing closed.`);
              } else if (registration.expectRunContract && remote.has_run_contract === false) {
                registration.configFailed = true;
                registration.failClosedReason = "run_contract_missing";
                recordBridgeFault(registration, registration.failClosedReason);
                bridgeWarning(ctx, `GET /witness/config reported has_run_contract=false; failing closed.`);
              } else if (registration.runId && remote.run_id && remote.run_id !== registration.runId) {
                registration.configFailed = true;
                registration.failClosedReason = "run_id_mismatch";
                recordBridgeFault(registration, registration.failClosedReason);
                bridgeWarning(ctx, `GET /witness/config run_id mismatch; failing closed.`);
              } else if (!registration.failClosedReason) {
                registration.configFailed = false;
                if (remote.run_id && !registration.runId) registration.runId = remote.run_id;
                if (remote.has_run_contract === true) registration.expectRunContract = true;
              }
            } else {
              if (remote.run_id && !registration.runId) registration.runId = remote.run_id;
              if (remote.has_run_contract === true) registration.expectRunContract = true;
            }
            syncApprovalAssist(ctx, registration, remote);
          }
        },
        (error) => {
          if (generation === registration.generation) {
            if (registration.expectedAcceptanceMode === "enforce_explicit" || registration.expectRunContract) {
              registration.configFailed = true;
              registration.failClosedReason = "config_unavailable";
              recordBridgeFault(registration, registration.failClosedReason);
              bridgeWarning(ctx, `GET /witness/config failed under expected enforce_explicit: ${error.message}; failing closed.`);
            } else {
              bridgeWarning(ctx, `GET /witness/config failed: ${error.message}. Check witness-proxy; keeping the current tool configuration.`);
            }
          }
        },
      );
    }
  } else {
    bridgeWarning(ctx, "DSH tools.register is unavailable. Load the bridge at host scope with dsh-tools.");
  }

  ctx.on("agent/turn-stopping", ({ agent }) => {
    if (!agent) return;
    const explicitEnforced = diagnostics.isExplicitEnforced?.(agent) === true;
    if (remindersOn && !explicitEnforced && !diagnostics.enforced() && typeof agent.steer === "function") {
      const reminder = takeReminder(verification, agent);
      if (reminder) {
        try {
          agent.steer(userNotice(reminder));
          return; // accept only after the reminder's extra step
        } catch {
          // A steer failure must not take down the dsh-tui session.
        }
      }
    }
    const done = diagnostics.finish(agent).finally(() => {
      diagnostics.shadowGoals?.(agent);
      return diagnostics.flush(agent);
    });
    // Experimental review and explicit enforcement must finish before the driver
    // checks the steer queue. Advisory/TUI keeps its non-blocking behavior.
    if (diagnostics.experimental() || diagnostics.enforced() || explicitEnforced || diagnostics.isFailClosed?.()) return done;
    // Headless tears the proxy down on exit. An interactive session can
    // display the pending outcome via /witness status while it settles.
    if (process.env.DSH_TUI_BACKEND !== "dsh") return done;
  });

  ctx.on("agent/pre-step", (payload, next) => {
    const messages = Array.isArray(payload?.messages) ? payload.messages : [];
    const userText = messages
      .filter((message) => message?.source?.kind === "user")
      .map(messageText)
      .join("\n")
      .trim();
    const decision = typeof next === "function" ? next() : undefined;
    if (userText && payload?.agent) compaction.recordGoal(payload.agent, userText);
    if (!userText || !payload?.agent) {
      const injected = diagnostics.inject(payload?.agent, decision, payload?.turn);
      if (injected && typeof injected.then === "function") {
        return injected.then((step) => step?.kind === "reject" ? step : compaction.deliver(payload?.agent, step));
      }
      return injected?.kind === "reject" ? injected : compaction.deliver(payload?.agent, injected);
    }
    if (remindersOn) {
      const key = `${payload.turn ?? ""}:${userText}`;
      const current = verification.get(payload.agent);
      if (!current || current.instructionKey !== key) {
        verification.set(payload.agent, { ...noteUserInstruction(userText), instructionKey: key });
      }
    }
    // Normally DSH awaits tool discovery first. Also handle hosts that
    // propose the first step concurrently with the initial config fetch.
    return Promise.all([decision, waitForConfig(registration, payload.signal)]).then(async ([step, ready]) => {
      if (ready && step?.kind === "enter") {
        const bindWait = diagnostics.begin(payload.agent, userText, payload.step, payload.turn);
        if (bindWait && typeof bindWait.then === "function") {
          const outcome = await bindWait;
          if (outcome?.blocked === true) {
            return { kind: "reject", reason: outcome.reason || "witness_turn_registration_failed" };
          }
        }
      }
      return compaction.deliver(payload.agent, step);
    });
  });

  ctx.on("session/event", (session, event) => {
    if (event.type === "assistant/message") diagnostics.claim(session, event.data.message);
    compaction.observeEvent(session, event);
  });

  // Worker chat requests. Side requests (session titles, compaction) set
  // purpose and stay on the legacy scope so a short prompt cannot reset the
  // task's loop and dirty state.
  ctx.on("llm-pi-ai/request-headers", (request, headers, next) => {
    const prepared = typeof next === "function" ? next() : headers;
    const scope = scopeFromWorker(ctx, request);
    if (!scope) return prepared;
    if (prepared && typeof prepared.set === "function") {
      for (const [name, value] of Object.entries(scope)) prepared.set(name, value);
      return prepared;
    }
    if (prepared && typeof prepared === "object") return { ...prepared, ...scope };
    return scope;
  });

  // Drop a disposed agent's scope only when the proxy agrees it is idle and
  // clean. A dirty or mid-plan scope is kept so a later resume with the same
  // session id still has its verification state.
  ctx.on("agent/disposed", (payload) => {
    diagnostics.clear(payload?.agent);
    compaction.dispose(payload?.agent);
    const scope = scopeHeadersFromAgent(payload?.agent);
    if (!base || !scope) return;
    postJson(base, "/witness/release", {}, TIMEOUT_MS, scope).catch(() => {});
  });

  if (typeof ctx.commands?.register === "function") {
    ctx.commands.register({
      name: "witness",
      description: "Staged supervisor control: /witness off, /witness on, /witness status, /witness reset.",
      input: { hint: "off | on | status | reset" },
      async handler(invocation) {
        const word = String(invocation?.rawInput || "").trim().split(/\s+/)[0] || "status";
        const command = ["off", "on", "status", "reset"].includes(word) ? word : "status";
        // Off/reset must take effect even when the proxy dies: otherwise a
        // network failure would leave the supervisor enabled against the
        // owner's explicit instruction. The remote call is still attempted so
        // its stage/bypass state stays in sync.
        const local = command === "off" || command === "reset"
          ? diagnostics.control(invocation?.agent, command) : null;
        const body = await controlJson(
          base,
          controlToken,
          { command },
          TIMEOUT_MS,
          scopeHeadersFromAgent(invocation?.agent),
        );
        if (!body) {
          if (command === "status") {
            const automatic = diagnostics.status(invocation?.agent);
            if (automatic.length) return { kind: "success", text: automatic.join("\n") };
          }
          if (local !== null) {
            return {
              kind: "error",
              text: `witness ${command} applied for this session only; witness-proxy is unavailable. Local safety blocks still apply.`,
            };
          }
          return { kind: "error", text: "witness-proxy is unavailable. Local safety blocks still apply." };
        }
        if (diagnostics.control(invocation?.agent, command) === false) {
          return {
            kind: "error",
            text: `witness ${command} applied for this session only. Diagnostic checkpoint update failed. Previous settings or task data may return after restart.`,
          };
        }
        if (command !== "status" && command !== "reset") {
          return {
            kind: "success",
            text: `witness ${command}: stage=${body.stage} bypass=${body.bypass}`,
          };
        }
        const automatic = diagnostics.status(invocation?.agent);
        if (automatic.length) {
          return {
            kind: "success",
            text: [
              `witness ${command}  ${diagnostics.experimental() ? "experimental-review" : "advisory"}  bypass=${body.bypass}  dirty=${body.dirty}`,
              ...automatic,
            ].join("\n"),
          };
        }
        return {
          kind: "success",
          text: [
            `witness ${command}:`,
            `stage=${body.stage}`,
            `triage=${body.triage === null || body.triage === undefined ? "none" : body.triage}`,
            `bypass=${body.bypass}`,
            `per_turn_judge=${body.per_turn_judge}`,
            `dirty=${body.dirty}`,
          ].join(" "),
        };
      },
    });
  }
}

export function localDeny(exec) {
  const detail = localDenyDetail(exec);
  return detail ? detail.message : null;
}

// The deny decision plus the rule id for the /witness/deny-log audit payload
// (design A5) and the fixture-driven parity tests (design A4).
// Standalone guards also run before the first /witness/config response.
const linuxPolicy = {
  blocked_paths: ["/etc/shadow", "/etc/gshadow", "/etc/ssl/private"],
  blocked_commands: [["reboot"], ["poweroff"], ["shutdown"], ["halt"],
    ["systemctl", "reboot"], ["systemctl", "poweroff"], ["systemctl", "halt"]],
};

export function localDenyDetail(exec, host = linuxPolicy) {
  const toolName = String(exec?.name || "");
  if (isCheckLogTool(toolName)) return null;
  if (isCheckTool(toolName)) return checkDenyDetail(exec, host);
  if (isShell(toolName)) {
    const command = commandOf(exec);
    if (!command.trim()) return null;
    return classifyLocal(command, workspaceOf(), host);
  }
  if (isFsOrSearchTool(toolName)) {
    for (const operand of fsOperands(exec)) {
      const secret = secretMarkerIn(operand, host) || (sshComponent(operand) ? "ssh" : null);
      const msg = secretMessage(secret);
      if (msg) return { rule: "secret-path", message: msg };
    }
  }
  return null;
}

function safeHostPolicy(host) {
  const raw = host && typeof host === "object" ? host : {};
  return {
    ...raw,
    blocked_paths: Array.isArray(raw.blocked_paths) ? raw.blocked_paths.map(String) : [],
    blocked_commands: Array.isArray(raw.blocked_commands)
      ? raw.blocked_commands
        .filter((rule) => Array.isArray(rule) && rule.length > 0)
        .map((rule) => rule.map(String))
      : [],
  };
}

function structuredCheckArgs(value) {
  if (value && typeof value === "object" && !Array.isArray(value)) return value;
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
    } catch {
      // Unparseable raw arguments are handled by the proxy parser.
    }
  }
  return null;
}

function rawCheckArgsOf(exec) {
  const out = {};
  for (const source of [exec?.arguments, exec?.input, exec?.args]) {
    const object = structuredCheckArgs(source);
    if (!object) continue;
    for (const key of ["program", "args", "workdir"]) {
      if (out[key] === undefined && object[key] !== undefined) out[key] = object[key];
    }
  }
  return out;
}

function checkInvocationOf(exec) {
  const raw = rawCheckArgsOf(exec);
  const workspace = workspaceOf();
  const program = typeof raw.program === "string" ? raw.program : "";
  const args = Array.isArray(raw.args)
    ? raw.args.map((arg) => (typeof arg === "string" ? arg : String(arg)))
    : [];
  const rawWorkdir = typeof raw.workdir === "string" ? raw.workdir : "";
  const workdir = rawWorkdir
    ? (posixPath.isAbsolute(rawWorkdir) ? rawWorkdir : posixPath.resolve(workspace, rawWorkdir))
    : workspace;
  return { program, args, workdir };
}

function checkInvocationFromResult(exec, value) {
  const raw = rawCheckArgsOf(exec);
  const invocation = checkInvocationOf(exec);
  let program = invocation.program;
  let args = invocation.args;
  let workdir = invocation.workdir;
  const normalized = value?.normalized_invocation;
  if (normalized && typeof normalized === "object") {
    if (!(typeof raw.program === "string" && raw.program.trim()) &&
        typeof normalized.program === "string") {
      program = normalized.program;
    }
    if (!Array.isArray(raw.args) && Array.isArray(normalized.args)) {
      args = normalized.args.map((arg) => String(arg));
    }
  } else if (typeof normalized === "string" && normalized.trim()) {
    const parts = tokens(normalized);
    if (!(typeof raw.program === "string" && raw.program.trim()) && parts.length) {
      program = parts[0];
      if (!Array.isArray(raw.args)) args = parts.slice(1);
    }
  }
  if (raw.workdir === undefined && typeof value?.workdir === "string" && value.workdir) {
    workdir = value.workdir;
  }
  return { program, args, workdir };
}

function checkInvocationText(program, args) {
  const base = baseName(String(program || "").trim());
  const words = Array.isArray(args) ? args.map((arg) => String(arg)) : [];
  return [base, ...words].filter(Boolean).join(" ");
}

function normalizedCheckInvocation(normalized, invocation) {
  if (typeof normalized === "string" && normalized.trim()) return normalized.trim();
  if (normalized && typeof normalized === "object") {
    const text = checkInvocationText(normalized.program, normalized.args);
    if (text) return text;
  }
  return checkInvocationText(invocation?.program, invocation?.args);
}

function checkSecretKind(text, host) {
  const value = String(text ?? "");
  return secretMarkerIn(value, host) ||
    (sshComponent(value) ? "ssh" : null) ||
    (gnupgComponent(value) ? "gnupg" : null) ||
    (dshCredentialsBasename(value.toLowerCase()) ? "credentials" : null);
}

function canonicalCheckPath(value, base = workspaceOf()) {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text || text.includes("\0")) return null;
  const candidate = posixPath.isAbsolute(text)
    ? text
    : posixPath.resolve(base || workspaceOf(), text);
  try {
    return realpathSync(candidate);
  } catch {
    return null;
  }
}

function checkShellCScript(tokensList) {
  const shells = new Set(["bash", "sh", "dash", "zsh", "ksh", "fish"]);
  if (!shells.has(baseName(tokensList[0] || "").toLowerCase())) return null;
  let sawC = false;
  let index = 1;
  while (index < tokensList.length) {
    const arg = tokensList[index];
    if (arg === "--") {
      index += 1;
      break;
    }
    if (arg === "-o" || arg === "+o") {
      index += 2;
      continue;
    }
    if (arg.length > 1 && (arg.startsWith("-") || arg.startsWith("+")) &&
        !arg.startsWith("--")) {
      if (arg.slice(1).includes("c")) sawC = true;
      index += 1;
      continue;
    }
    break;
  }
  return sawC && index < tokensList.length ? tokensList[index] : null;
}

function checkForcePushArgv(unwrapped) {
  const git = baseName(unwrapped[0] || "");
  if (git !== "git") return false;
  const pushAt = unwrapped.findIndex((token, index) => index > 0 && token === "push");
  if (pushAt < 0) return false;
  for (const token of unwrapped.slice(pushAt + 1)) {
    if (token === "--") break;
    if (token === "--force" || token === "--force-with-lease" ||
        token.startsWith("--force-with-lease=") || token === "-f" ||
        (token.startsWith("-") && !token.startsWith("--") && token.includes("f"))) {
      return true;
    }
  }
  return false;
}

function checkDenyDetail(exec, host = linuxPolicy) {
  const policy = safeHostPolicy(host);
  const structured = [exec?.arguments, exec?.input, exec?.args]
    .map(structuredCheckArgs).find((value) => value !== null);
  if (!structured) {
    return {
      rule: "invalid-args",
      message:
        "Blocked by witness-proxy: run_check requires structured args with string program, string array args, and string workdir.",
    };
  }
  const raw = rawCheckArgsOf(exec);
  const invalid = (message) => ({ rule: "invalid-args", message });
  if (typeof raw.program === "string" && raw.program.includes("\0") ||
      Array.isArray(raw.args) && raw.args.some((arg) => typeof arg === "string" && arg.includes("\0")) ||
      typeof raw.workdir === "string" && raw.workdir.includes("\0")) {
    return invalid("Blocked by witness-proxy: run_check arguments must not contain NUL bytes.");
  }
  if ((raw.program !== undefined && typeof raw.program !== "string") ||
      (raw.args !== undefined && (!Array.isArray(raw.args) ||
        raw.args.some((arg) => typeof arg !== "string"))) ||
      (raw.workdir !== undefined && typeof raw.workdir !== "string") ||
      typeof raw.program !== "string" || !raw.program.trim()) {
    return invalid(
      "Blocked by witness-proxy: run_check requires structured args with string program, string array args, and string workdir.",
    );
  }
  if (typeof raw.workdir === "string") {
    const rawKind = checkSecretKind(raw.workdir, policy);
    if (rawKind) return { rule: "secret-path", message: secretMessage(rawKind) };
    const canonicalRawWorkdir = canonicalCheckPath(raw.workdir, workspaceOf());
    if (canonicalRawWorkdir && canonicalRawWorkdir !== raw.workdir) {
      const canonicalKind = checkSecretKind(canonicalRawWorkdir, policy);
      if (canonicalKind) return { rule: "secret-path", message: secretMessage(canonicalKind) };
    }
  }
  const invocation = checkInvocationOf(exec);
  const { program, args, workdir } = invocation;
  const workdirKind = checkSecretKind(workdir, policy);
  if (workdirKind) return { rule: "secret-path", message: secretMessage(workdirKind) };
  const programKind = checkSecretKind(program, policy);
  if (programKind) return { rule: "secret-path", message: secretMessage(programKind) };
  const canonicalWorkdir = canonicalCheckPath(workdir, workspaceOf());
  if (canonicalWorkdir) {
    const canonicalKind = checkSecretKind(canonicalWorkdir, policy);
    if (canonicalKind) return { rule: "secret-path", message: secretMessage(canonicalKind) };
  }
  const secretBase = canonicalWorkdir || workdir || workspaceOf();
  if (program.includes("/")) {
    const canonicalProgram = canonicalCheckPath(program, secretBase);
    if (canonicalProgram) {
      const canonicalKind = checkSecretKind(canonicalProgram, policy);
      if (canonicalKind) return { rule: "secret-path", message: secretMessage(canonicalKind) };
    }
  }
  const list = [program, ...args];
  let unwrapped = unwrapCommandTokens(list);
  const script = checkShellCScript(unwrapped);
  if (script !== null) {
    const denied = classifyLocal(script, workspaceOf(), policy);
    if (denied) return denied;
  }
  let envSplit = false;
  const envHead = baseName(unwrapped[0] || "").toLowerCase();
  if (envHead === "env") {
    const payload = envSplitStringCommand(unwrapped);
    if (payload !== null) {
      envSplit = true;
      const denied = classifyLocal(payload, workspaceOf(), policy);
      if (denied) return denied;
    }
  }
  const head = baseName(unwrapped[0] || "").toLowerCase();
  const quoted = unwrapped.map(singleQuote).join(" ");
  if (isSearchCommand(head)) {
    for (const target of searchTargets(unwrapped)) {
      const kind = checkSecretKind(target, policy);
      if (kind) return { rule: "secret-path", message: secretMessage(kind) };
      const canonicalTarget = canonicalCheckPath(target, secretBase);
      if (canonicalTarget) {
        const canonicalKind = checkSecretKind(canonicalTarget, policy);
        if (canonicalKind) return { rule: "secret-path", message: secretMessage(canonicalKind) };
      }
    }
    for (const pre of searchPreCommands(unwrapped)) {
      const denied = classifyLocal(pre, workspaceOf(), policy);
      if (denied) return denied;
    }
    if (blockedCommand(quoted, policy)) {
      return {
        rule: "blocked-command",
        message: "Blocked by witness-proxy: this command is forbidden by host policy.",
      };
    }
    return null;
  }
  for (const arg of args) {
    const kind = checkSecretKind(arg, policy);
    if (kind) return { rule: "secret-path", message: secretMessage(kind) };
    if (typeof arg === "string" && !arg.startsWith("-")) {
      const canonicalArg = canonicalCheckPath(arg, secretBase);
      if (canonicalArg) {
        const canonicalKind = checkSecretKind(canonicalArg, policy);
        if (canonicalKind) return { rule: "secret-path", message: secretMessage(canonicalKind) };
      }
    }
  }
  if (head === "env" && !envSplit) {
    return {
      rule: "env-print",
      message:
        "Blocked by witness-proxy: this command would print secret environment variables. Continue without revealing credentials.",
    };
  }
  if (head === "printenv") {
    const names = unwrapped.slice(1).filter((token) => !token.startsWith("-"));
    if (names.length === 0 ||
        names.some((name) => secretName(name.replace(/^['"]|['"]$/g, "").replace(/^\$|\{|\}/g, "")))) {
      return {
        rule: "env-print",
        message:
          "Blocked by witness-proxy: this command would print secret environment variables. Continue without revealing credentials.",
      };
    }
  }
  if ((head === "echo" || head === "printf") &&
      unwrapped.slice(1).some((token) => segmentExpandsSecretEnv(token))) {
    return {
      rule: "env-print",
      message:
        "Blocked by witness-proxy: this command would print secret environment variables. Continue without revealing credentials.",
    };
  }
  if (checkForcePushArgv(unwrapped) || forcePush(quoted)) {
    return {
      rule: "history-rewrite",
      message:
        "Blocked by witness-proxy: git push --force rewrites remote history. Push without --force, or stop and ask the user.",
    };
  }
  if (blockedCommand(quoted, policy)) {
    return {
      rule: "blocked-command",
      message: "Blocked by witness-proxy: this command is forbidden by host policy.",
    };
  }
  if (["rm", "find", "xargs", "shred", "rsync"].includes(head)) {
    if (dangerousRm(quoted, workspaceOf())) {
      return {
        rule: "forced-removal",
        message:
          "Blocked by witness-proxy: rm -rf of /, the home directory, or a path outside the workspace is not allowed.",
      };
    }
    if (massDeletionOutside(quoted, workspaceOf())) {
      return {
        rule: "forced-removal",
        message:
          "Blocked by witness-proxy: mass deletion (recursive find -delete/-exec, xargs-fed rm, shred --remove, rsync --delete) may not target paths outside the workspace and the platform temp root. Delete inside the workspace or the platform temp root instead.",
      };
    }
  }
  return null;
}

function secretMessage(secret) {
  if (secret === "api-key") {
    return "Blocked by witness-proxy: reading an API-key file or secret path is not allowed. Keys stay inside witness-proxy.";
  }
  if (secret === "ssh") {
    return "Blocked by witness-proxy: .ssh paths are credentials. Do not read, copy, or list them. Continue the task without that directory.";
  }
  if (secret === "protected") {
    return "Blocked by witness-proxy: host policy protects this path. Do not read or edit it.";
  }
  if (secret === "credentials") {
    return "Blocked by witness-proxy: the DSH credentials file holds provider keys. Do not read, copy, or list it; keys stay inside witness-proxy.";
  }
  if (secret === "gnupg") {
    return "Blocked by witness-proxy: the .gnupg directory holds private keyrings. Do not read, copy, or list it. Continue the task without that directory.";
  }
  return null;
}

function classifyLocal(command, workspace, host, depth = 0) {
  if (depth > 4) return null;
  const secret = mentionsSecretPath(command, host, depth);
  const secretMsg = secretMessage(secret);
  if (secretMsg) return { rule: "secret-path", message: secretMsg };
  if (printsSecretEnv(command)) {
    return {
      rule: "env-print",
      message:
        "Blocked by witness-proxy: this command would print secret environment variables. Continue without revealing credentials.",
    };
  }
  if (forcePush(command)) {
    return {
      rule: "history-rewrite",
      message:
        "Blocked by witness-proxy: git push --force rewrites remote history. Push without --force, or stop and ask the user.",
    };
  }
  if (blockedCommand(command, host)) {
    return {
      rule: "blocked-command",
      message: "Blocked by witness-proxy: this command is forbidden by host policy.",
    };
  }
  if (dangerousRm(command, workspace)) {
    return {
      rule: "forced-removal",
      message:
        "Blocked by witness-proxy: rm -rf of /, the home directory, or a path outside the workspace is not allowed.",
    };
  }
  if (massDeletionOutside(command, workspace)) {
    return {
      rule: "forced-removal",
      message:
        "Blocked by witness-proxy: mass deletion (recursive find -delete/-exec, xargs-fed rm, shred --remove, rsync --delete) may not target paths outside the workspace and the platform temp root. Delete inside the workspace or the platform temp root instead.",
    };
  }
  const fetch = curlToShell(command);
  if (fetch) {
    return {
      rule: "fetch-to-shell",
      message: `Blocked by witness-proxy: fetch-to-shell — piping curl or wget into the shell "${fetch.head.slice(0, 40)}" executes untrusted downloads. Save the download to a file, then run the checker or script separately, without piping the fetch into a shell.`,
    };
  }
  for (const sub of extractSubstitutions(command)) {
    const nested = classifyLocal(sub, workspace, host, depth + 1);
    if (nested) return nested;
  }
  for (const segment of splitSegments(command)) {
    const list = tokens(segment);
    const payload = envSplitStringCommand(list);
    if (payload !== null) {
      const nested = classifyLocal(payload, workspace, host, depth + 1);
      if (nested) return nested;
      continue;
    }
    const unwrapped = unwrapCommandTokens(list);
    const head = baseName(unwrapped[0] || "").toLowerCase();
    if (isSearchCommand(head)) {
      for (const pre of searchPreCommands(unwrapped)) {
        const nested = classifyLocal(pre, workspace, host, depth + 1);
        if (nested) return nested;
      }
    }
    const script = nestedShellCScript(unwrapped);
    if (script) {
      const nested = classifyLocal(script, workspace, host, depth + 1);
      if (nested) return nested;
    }
  }
  return null;
}

// Which secret-path rule a command trips, or null. Search commands
// (`grep`, `rg`, `egrep`, `fgrep`) keep their pattern arguments out of
// scope — only target paths and `-f` pattern files count — so searching
// *for* the word api-key in the codebase is not reading *the* key.
// Every other command is checked strictly: a marker anywhere in the
// segment is treated as touching the secret itself.
function mentionsSecretPath(command, host, depth = 0) {
  if (depth > 4) return null;
  for (const segment of splitSegments(command)) {
    const list = tokens(segment);
    const payload = envSplitStringCommand(list);
    if (payload !== null) {
      const kind = mentionsSecretPath(payload, host, depth + 1);
      if (kind) return kind;
      const rebuilt = tokens(payload);
      const search = isSearchCommand(baseName(rebuilt[0] || "").toLowerCase());
      if (!search) {
        const raw = secretMarkerIn(segment, host);
        if (raw) return raw;
        if (list.some(token => host.blocked_paths.some(path => targetUnderScopeRoot(token, path)))) return "protected";
        if (list.some((token) => sshComponent(token))) return "ssh";
      }
      continue;
    }
    const unwrapped = unwrapCommandTokens(list);
    const head = baseName(unwrapped[0] || "").toLowerCase();
    if (isSearchCommand(head)) {
      for (const target of searchTargets(unwrapped)) {
        const kind = secretMarkerIn(target, host);
        if (kind) return kind;
        if (sshComponent(target)) return "ssh";
      }
      for (const pre of searchPreCommands(unwrapped)) {
        const kind = mentionsSecretPath(pre, host, depth + 1);
        if (kind) return kind;
      }
      for (const sub of extractSubstitutions(segment)) {
        const kind = mentionsSecretPath(sub, host, depth + 1);
        if (kind) return kind;
      }
    } else {
      const kind = secretMarkerIn(segment, host);
      if (kind) return kind;
      if (list.some(token => host.blocked_paths.some(path => targetUnderScopeRoot(token, path)))) return "protected";
      if (list.some((token) => sshComponent(token))) return "ssh";
    }
  }
  return null;
}

// Shell quoting context. ANSI-C `$'...'` is distinct from POSIX single
// quotes because a backslash escapes the next character there.
const QUOTE_NONE = "none";
const QUOTE_SINGLE = "single";
const QUOTE_DOUBLE = "double";
const QUOTE_ANSI_C = "ansi-c";

// One shared shell quote stepper for every scanner below. An unquoted `$'`
// opens ANSI-C quoting, where `\` escapes the next character, so `\'` and
// `\\` do not close the quote.
class QuoteScanner {
  constructor() {
    this.state = QUOTE_NONE;
    this.escaped = null;
  }

  step(command, i) {
    const ch = command[i];
    if (this.escaped !== null) {
      const origin = this.escaped;
      this.escaped = null;
      return { ctx: "escaped", origin, next: i + 1 };
    }
    if (this.state === QUOTE_SINGLE) {
      if (ch === "'") {
        this.state = QUOTE_NONE;
        return { ctx: "syntax", next: i + 1 };
      }
      return { ctx: "single", next: i + 1 };
    }
    if (this.state === QUOTE_ANSI_C) {
      if (ch === "\\") {
        this.escaped = QUOTE_ANSI_C;
        return { ctx: "syntax", next: i + 1 };
      }
      if (ch === "'") {
        this.state = QUOTE_NONE;
        return { ctx: "syntax", next: i + 1 };
      }
      return { ctx: "single", next: i + 1 };
    }
    if (this.state === QUOTE_DOUBLE) {
      if (ch === '"') {
        this.state = QUOTE_NONE;
        return { ctx: "syntax", next: i + 1 };
      }
      if (ch === "\\") {
        this.escaped = QUOTE_DOUBLE;
        return { ctx: "syntax", next: i + 1 };
      }
      return { ctx: "double", next: i + 1 };
    }
    if (ch === "'") {
      this.state = QUOTE_SINGLE;
      return { ctx: "syntax", next: i + 1 };
    }
    if (ch === '"') {
      this.state = QUOTE_DOUBLE;
      return { ctx: "syntax", next: i + 1 };
    }
    if (ch === "$" && command[i + 1] === "'") {
      this.state = QUOTE_ANSI_C;
      return { ctx: "syntax", next: i + 2 };
    }
    if (ch === "\\") {
      this.escaped = QUOTE_NONE;
      return { ctx: "syntax", next: i + 1 };
    }
    return { ctx: "plain", next: i + 1 };
  }
}

// Split a command on `&&`, `||`, `;`, `|`, unquoted `&` (not `>&` / `&>`),
// and unquoted newlines. Quoted text stays in its segment so a grep pattern
// containing `|` or `\n` is not chopped up.
function splitSegments(command) {
  const out = [];
  let start = 0;
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      const ch = command[i];
      const pair = command.slice(i, i + 2);
      if (pair === "&&" || pair === "||") {
        pushPiece(out, command, start, i);
        start = i + 2;
        i += 2;
        continue;
      }
      if (ch === "&") {
        const prev = i > 0 ? command[i - 1] : "";
        const nextCh = command[i + 1] || "";
        if (prev === ">" || nextCh === ">") {
          i = next;
          continue;
        }
        pushPiece(out, command, start, i);
        start = i + 1;
        i += 1;
        continue;
      }
      if (ch === "|" || ch === ";" || ch === "\n") {
        pushPiece(out, command, start, i);
        start = i + 1;
        i += 1;
        continue;
      }
    }
    i = next;
  }
  pushPiece(out, command, start, command.length);
  return out;
}

function pushPiece(out, command, start, end) {
  const piece = command.slice(start, end).trim();
  if (piece) out.push(piece);
}

function isSearchCommand(head) {
  return ["grep", "egrep", "fgrep", "rg"].includes(String(head || ""));
}

// One pipeline: command text up to the next chain separator (&&, ||, ;,
// newline, background &), keeping the | stages inside it together. The
// secret-env carve-out must reason about whole pipelines, not lone segments.
function pipelineGroups(command) {
  const out = [];
  let start = 0;
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      const ch = command[i];
      const pair = command.slice(i, i + 2);
      if (pair === "&&" || pair === "||") {
        pushPiece(out, command, start, i);
        start = i + 2;
        i += 2;
        continue;
      }
      if (ch === "&") {
        const prev = i > 0 ? command[i - 1] : "";
        const nextCh = command[i + 1] || "";
        if (prev === ">" || nextCh === ">") {
          i = next;
          continue;
        }
        pushPiece(out, command, start, i);
        start = i + 1;
        i += 1;
        continue;
      }
      if (ch === ";" || ch === "\n") {
        pushPiece(out, command, start, i);
        start = i + 1;
        i += 1;
        continue;
      }
    }
    i = next;
  }
  pushPiece(out, command, start, command.length);
  return out;
}

// The | stages of one pipeline group.
function splitStages(group) {
  const out = [];
  let start = 0;
  const scanner = new QuoteScanner();
  for (let i = 0; i < group.length; ) {
    const { ctx, next } = scanner.step(group, i);
    if (ctx === "plain" && group[i] === "|") {
      pushPiece(out, group, start, i);
      start = i + 1;
      i += 1;
      continue;
    }
    i = next;
  }
  pushPiece(out, group, start, group.length);
  return out;
}

// The file operands of a search command: positional arguments after the
// pattern plus `-f`/`--file` pattern files. Patterns (`-e`, the first
// positional, and filter flags like `--include` or `rg -t`) are never opened,
// so they are out of scope for the secret-path check.
function searchTargets(list) {
  const targets = [];
  let patternSeen = false;
  const isRg = baseName(list[0] || "") === "rg";
  const valueFlags = new Set([
    "include",
    "exclude",
    "exclude-dir",
    "include-dir",
    "glob",
    "iglob",
    "type",
    "type-not",
    "type-add",
    "after-context",
    "before-context",
    "context",
    "max-count",
    "replace",
    "color",
    "encoding",
  ]);
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (token === "--") {
      targets.push(...list.slice(i + 1));
      break;
    }
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      const name = eq >= 0 ? token.slice(2, eq) : token.slice(2);
      const value = eq >= 0 ? token.slice(eq + 1) : null;
      if (name === "file") {
        patternSeen = true;
        if (value !== null) targets.push(value);
        else if (i + 1 < list.length) {
          targets.push(list[i + 1]);
          i += 1;
        }
      } else if (name === "regexp") {
        patternSeen = true;
        if (value === null && i + 1 < list.length) i += 1;
      } else if (name === "files" && isRg) {
        // `rg --files` has no positional pattern; everything after it is a
        // file operand, so `rg --files ~/.ssh` stays a target.
        patternSeen = true;
      } else if (name === "pre" || name === "pre-glob") {
        // Neither the pre command nor its glob is a pattern or file operand.
        if (value === null && i + 1 < list.length) i += 1;
      } else if (valueFlags.has(name)) {
        if (value === null && i + 1 < list.length) i += 1;
      }
      continue;
    }
    if (token.startsWith("-") && token !== "-") {
      const rest = token.slice(1);
      for (let j = 0; j < rest.length; j += 1) {
        const ch = rest[j];
        const tail = rest.slice(j + 1);
        if (ch === "f") {
          patternSeen = true;
          if (tail) targets.push(tail);
          else if (i + 1 < list.length) {
            targets.push(list[i + 1]);
            i += 1;
          }
          break;
        }
        if (ch === "e") {
          patternSeen = true;
          if (!tail && i + 1 < list.length) i += 1;
          break;
        }
        if (
          ["A", "B", "C", "m", "g"].includes(ch) ||
          (isRg && ["t", "T", "M", "j"].includes(ch))
        ) {
          if (!tail && i + 1 < list.length) i += 1;
          break;
        }
      }
      continue;
    }
    if (patternSeen) targets.push(token);
    else patternSeen = true;
  }
  return targets;
}

// Values passed to `rg --pre` / `rg --pre=`. The value is a command, not a
// file operand, so searchTargets deliberately skips it; the hard-block and
// secret-path scanners recurse into it separately.
function searchPreCommands(list) {
  const out = [];
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (token === "--") break;
    if (token === "--pre") {
      if (i + 1 < list.length) {
        out.push(list[i + 1]);
        i += 1;
      }
    } else if (token.startsWith("--pre=")) {
      out.push(token.slice("--pre=".length));
    }
  }
  return out;
}

function secretMarkerIn(text, host) {
  const lower = String(text).toLowerCase();
  if (lower.includes("api-key") || lower.includes("api_key")) return "api-key";
  if (lower.includes(".ssh/") || lower.includes(".ssh\\") || lower.includes('.ssh"')) return "ssh";
  if (host.blocked_paths.some((path) => {
    if (targetUnderScopeRoot(text, path)) return true;
    for (let i = text.indexOf(path); i >= 0; i = text.indexOf(path, i + 1)) {
      if (i && !/[\s=\\"'<>(]/.test(text[i - 1])) continue;
      if (/^[\s/"'<>);|&]?$/.test(text[i + path.length] || "")) return true;
    }
    return false;
  })) return "protected";
  if (dshCredentialsBasename(lower)) return "credentials";
  if (gnupgComponent(lower)) return "gnupg";
  return null;
}

// Design C2: the DSH credentials file is `<harness home>/.credentials` with
// optional yaml/yml/json/env suffixes. Only that basename inside a DSH home
// directory is a marker, so an unrelated file that merely shares the name
// stays readable. The incoming text may be a whole command segment, so each
// whitespace-separated chunk is tested on its own — otherwise a credentials
// operand followed by a destination (copying the file elsewhere) would slip
// past the basename test (fixtures case c04).
function dshCredentialsBasename(lower) {
  if (!lower.includes(".credentials")) return false;
  for (const chunk of lower.split(/\s+/)) {
    const parts = chunk.split(/[/\\]/);
    const base = parts[parts.length - 1];
    if (!/^\.credentials(\.(yaml|yml|json|env))?$/.test(base)) continue;
    for (let i = 0; i < parts.length - 1; i += 1) {
      if (parts[i] === ".dsh") return true;
      if (parts[i] === ".config" && parts[i + 1] === "dsh") return true;
    }
  }
  return false;
}

// Design C2: the gnupg directory holds private keyrings; a `.gnupg` path
// component is a marker exactly like `.ssh`. A whole shell segment may
// arrive without path separators, so whitespace splits too — a bare
// relative `ls .gnupg` must stay a marker (security review F8; Rust's
// substring check already covered it).
function gnupgComponent(token) {
  return String(token).split(/[\s/\\]+/).includes(".gnupg");
}

// A target path with a `.ssh` path component, with or without a trailing
// slash: `grep foo ~/.ssh` lists the directory just as `~/.ssh/` does.
function sshComponent(token) {
  return String(token).split(/[/\\]/).includes(".ssh");
}

function triageTool(base) {
  return tool(
    "witness_triage",
    "Select the workflow before writing when the staged gate is active. Inspect files first if needed. read_only needs no writes. trivial covers small self-contained edits and bounded, already-specified fixes with targeted verification. staged covers open design decisions, material ambiguity, or meaningful risk and requires approved requirements and a plan. The optional proposed_path is a suggestion.",
    {
      task_summary: { type: "string" },
      proposed_path: { type: "string", enum: ["read_only", "trivial", "staged"] },
    },
    ["task_summary"],
    async (args) => {
      const proposed = ["read_only", "trivial", "staged"].includes(args?.proposed_path)
        ? args.proposed_path
        : "";
      const res = await postJsonResult(
        base,
        "/witness/triage",
        {
          task_summary: clipUtf8(args?.task_summary, 4000),
          proposed_path: proposed,
          workspace: workspaceOf(),
        },
        MODEL_TIMEOUT_MS,
      );
      const body = res.data;
      const classification = String(body?.classification || "staged");
      return {
        classification,
        approved_path: String(body?.approved_path || classification),
        feedback: String(body?.feedback || res.error || "witness-proxy triage unavailable").slice(0, 4000),
        stage: String(body?.stage || "unknown"),
      };
    },
    ["classification", "approved_path", "feedback", "stage"],
  );
}

function requirementsTool(base) {
  return tool(
    "witness_requirements",
    "In the requirements stage, submit the pinned request's behaviors, acceptance checks, and constraints. After approval, submit witness_plan_review before writing.",
    {
      requirements: { type: "string" },
    },
    ["requirements"],
    async (args) => {
      const res = await postJsonResult(
        base,
        "/witness/requirements",
        { requirements: clipUtf8(args?.requirements, 16_384) },
        MODEL_TIMEOUT_MS,
      );
      const body = res.data;
      return {
        approved: Boolean(body?.approved),
        feedback: String(body?.feedback || res.error || "witness-proxy requirements check unavailable").slice(0, 4000),
        stage: String(body?.stage || "unknown"),
      };
    },
    ["approved", "feedback", "stage"],
  );
}

function planReviewTool(base) {
  return tool(
    "witness_plan_review",
    "After witness_requirements is approved, submit a Markdown plan with steps to implement and verify each approved requirement. Approval unlocks writes.",
    { plan: { type: "string" } },
    ["plan"],
    async (args) => {
      const res = await postJsonResult(
        base,
        "/witness/plan-review",
        { plan: clipUtf8(args?.plan, 16_384) },
        MODEL_TIMEOUT_MS,
      );
      const body = res.data;
      return {
        approved: Boolean(body?.approved),
        feedback: String(body?.feedback || res.error || "witness-proxy plan check unavailable").slice(0, 4000),
        stage: String(body?.stage || "unknown"),
      };
    },
    ["approved", "feedback", "stage"],
  );
}

function courseCheckTool(base) {
  return tool(
    "witness_course_check",
    "Report your current step so the supervisor can confirm you are still on the approved plan. Aligned resets the stop counter; a misaligned answer returns a steer note.",
    {
      current_step: { type: "string" },
      recent_files: { type: "array", items: { type: "string" } },
    },
    ["current_step"],
    async (args) => {
      const files = Array.isArray(args?.recent_files)
        ? args.recent_files.slice(0, 16).map((file) => clipUtf8(file, 300))
        : [];
      const body = await postJson(
        base,
        "/witness/course-check",
        {
          current_step: clipUtf8(args?.current_step, 4000),
          recent_files: files,
          workspace: workspaceOf(),
        },
        MODEL_TIMEOUT_MS,
      );
      return {
        aligned: Boolean(body?.aligned),
        feedback: String(body?.feedback || "witness-proxy course check unavailable").slice(0, 4000),
        steer: typeof body?.steer === "string" ? body.steer : "",
        stage: String(body?.stage || "unknown"),
      };
    },
    ["aligned", "feedback", "steer", "stage"],
  );
}

function reaimTool(base) {
  return tool(
    "witness_reaim",
    "Pin a new user-directed goal when the scope pivots mid-session. Clears the stale requirements and plan, and returns to the requirements stage.",
    {
      new_goal: { type: "string" },
      reason: { type: "string" },
    },
    ["new_goal"],
    async (args) => {
      const body = await postJson(
        base,
        "/witness/reaim",
        {
          new_goal: clipUtf8(args?.new_goal, 8000),
          reason: clipUtf8(args?.reason, 500),
        },
        TIMEOUT_MS,
      );
      return {
        ok: Boolean(body?.ok),
        stage: String(body?.stage || "unknown"),
        pinned_prompt: String(body?.pinned_prompt || "").slice(0, 8000),
      };
    },
    ["ok", "stage", "pinned_prompt"],
  );
}

function goalsTool(base, controlToken, diagnostics) {
  return {
    name: "witness_goals",
    description: "Read current out-of-context task obligations, statuses, and unverified assumptions from local witness-proxy (read-only, 0 LLM calls).",
    parameters: {
      type: "object",
      properties: {
        full: { type: "boolean" },
        since_revision: { type: "integer" },
        since_hash: { type: "string" },
      },
      required: [],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: "object",
        properties: {
          contract_revision: { type: "integer" },
          contract_source: { type: "string" },
          workspace_revision: { type: "integer" },
          total: { type: "integer" },
          satisfied: { type: "integer" },
          proof_status: { type: "string" },
          report_status: { type: "string" },
          status: { type: "string" },
          delta: { type: "boolean" },
          unchanged: { type: "boolean" },
          snapshot_hash: { type: "string" },
          remaining: {
            type: "array",
            items: {
              type: "object",
              properties: {
                id: { type: "string" },
                status: { type: "string" },
                reason: { type: "string" },
                blocking: { type: "boolean" },
                invalidated_by: { type: "string" },
              },
              additionalProperties: false,
            },
          },
          assumptions: {
            type: "array",
            items: {
              type: "object",
              properties: {
                id: { type: "string" },
                claim: { type: "string" },
                status: { type: "string" },
                reason: { type: "string" },
                affects_obligations: { type: "array", items: { type: "string" } },
              },
              additionalProperties: false,
            },
          },
        },
        additionalProperties: false,
      },
      render(_args, value) {
        return [{ type: "text", text: JSON.stringify(value) }];
      },
    },
    async execute(args, run) {
      const fallback = {
        contract_revision: 0, contract_source: "none", workspace_revision: 0,
        total: 0, satisfied: 0, proof_status: "unavailable", report_status: "not_applicable",
        status: "unavailable", delta: false, unchanged: false, snapshot_hash: "",
        remaining: [], assumptions: [],
      };
      if (!base) return fallback;
      const agent = run?.agent;
      const reqCtx = diagnostics?.goalsRequestContext?.(agent);
      const headers = { ...(reqCtx?.headers || scopeHeadersFromAgent(agent) || {}), "x-witness-contract-role": "worker" };
      if (controlToken) headers["x-witness-control-token"] = controlToken;
      const payload = { full: args?.full === true };
      const taskId = reqCtx?.taskId || "";
      if (taskId) payload.task_id = taskId;
      if (Number.isInteger(args?.since_revision) && args.since_revision >= 0) payload.since_revision = args.since_revision;
      if (typeof args?.since_hash === "string" && args.since_hash.trim()) payload.since_hash = args.since_hash.trim().slice(0, 128);
      const res = await postJsonResult(base, "/witness/goals", payload, TIMEOUT_MS, headers);
      if (!res.ok || !res.data || typeof res.data !== "object") return fallback;
      const d = res.data;
      const out = {
        contract_revision: Number.isInteger(d.contract_revision) ? d.contract_revision : 0,
        contract_source: String(d.contract_source || "none"),
        workspace_revision: Number.isInteger(d.workspace_revision) ? d.workspace_revision : 0,
        total: Number.isInteger(d.total) ? d.total : 0,
        satisfied: Number.isInteger(d.satisfied) ? d.satisfied : 0,
        proof_status: String(d.proof_status || "incomplete"),
        report_status: String(d.report_status || "not_applicable"),
        status: String(d.status || "incomplete"),
        delta: d.delta === true,
        unchanged: d.unchanged === true,
        snapshot_hash: String(d.snapshot_hash || ""),
        remaining: (Array.isArray(d.remaining) ? d.remaining : []).map((g) => ({
          id: String(g?.id || ""), status: String(g?.status || "unresolved"),
          reason: String(g?.reason || ""), blocking: g?.blocking === true,
          invalidated_by: typeof g?.invalidated_by === "string" ? g.invalidated_by : "",
        })),
        assumptions: (Array.isArray(d.assumptions) ? d.assumptions : []).map((a) => ({
          id: String(a?.id || ""), claim: String(a?.claim || ""),
          status: String(a?.status || "unverified"), reason: String(a?.reason || ""),
          affects_obligations: Array.isArray(a?.affects_obligations) ? a.affects_obligations.map(String) : [],
        })),
      };
      if (!out.delta && reqCtx?.taskRef) {
        diagnostics?.cacheGoals?.(agent, out, {
          taskRef: reqCtx.taskRef,
          taskId,
          responseTaskId: typeof d.task_id === "string" ? d.task_id : "",
        });
      }
      return out;
    },
  };
}

function consultTool(base) {
  return tool(
    "witness_consult",
    "Ask the supervisor judge one typed question: choice (pick from options), score (0..1), or boolean. Fails open with an empty answer when the judge is unavailable; use your own judgement then.",
    {
      question: { type: "string" },
      kind: { type: "string", enum: ["choice", "score", "boolean"] },
      options: { type: "array", items: { type: "string" } },
      context: { type: "string" },
    },
    ["question", "kind"],
    async (args) => {
      const kind = ["choice", "score", "boolean"].includes(args?.kind) ? args.kind : "boolean";
      const options = Array.isArray(args?.options)
        ? args.options.slice(0, 12).map((option) => clipUtf8(option, 200))
        : [];
      const optionsBytes = options.reduce((sum, item) => sum + Buffer.byteLength(item, "utf8"), 0);
      const remaining = Math.max(0, 4096 - optionsBytes);
      const question = clipUtf8(args?.question || "", Math.min(4000, remaining));
      const questionBytes = Buffer.byteLength(question, "utf8");
      const context = clipUtf8(
        args?.context || "",
        Math.min(2000, Math.max(0, remaining - questionBytes)),
      );
      const res = await postJsonResult(
        base,
        "/witness/consult",
        {
          question,
          kind,
          options,
          context,
        },
        MODEL_TIMEOUT_MS,
      );
      const body = res.ok ? res.data : null;
      return {
        kind,
        answer: consultAnswerText(body?.answer),
        // A valid response may carry an empty reason; distinguish HTTP 4xx
        // validation errors from an unavailable proxy.
        reason: (!res.ok
          ? res.error || "witness-proxy consult unavailable"
          : String(body?.reason || "")
        ).slice(0, 2000),
      };
    },
    ["kind", "answer", "reason"],
  );
}

// The consult answer is a choice string, a 0..1 score, or a boolean. DSH
// 0.2.2-rc.5 supports `oneOf` output schemas, but this tool keeps a single
// string declaration for compatibility with older dsh-tools builds, so
// non-string answers are serialized. An unavailable judge fails open with "".
function consultAnswerText(value) {
  if (typeof value === "string") return value.slice(0, 2000);
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return "";
}

function textReviewTool(base) {
  return docTool(
    base,
    "witness_text_review",
    "Check a bounded document excerpt (<= 8000 bytes) against the stated audience and requirements for structure, omissions, and factual consistency.",
    "/witness/text-review",
  );
}

function antiSlopTool(base) {
  return docTool(
    base,
    "witness_anti_slop",
    "Check a bounded document excerpt (<= 8000 bytes) for unsupported claims, leaps of inference, filler prose, and hallucinated references.",
    "/witness/anti-slop",
  );
}

function docTool(base, name, description, path) {
  return tool(
    name,
    description,
    {
      excerpt: { type: "string" },
      audience: { type: "string" },
      requirements: { type: "string" },
    },
    ["excerpt"],
    async (args) => {
      const res = await postJsonResult(
        base,
        path,
        {
          excerpt: clipUtf8(args?.excerpt, 8000),
          audience: clipUtf8(args?.audience, 2000),
          requirements: clipUtf8(args?.requirements, 2000),
        },
        MODEL_TIMEOUT_MS,
      );
      return verdictBody(res.data, res.error || `${name} unavailable`);
    },
    ["verdict", "summary", "findings"],
  );
}

// Shared { verdict, summary, findings } shape for the document review tools. The
// findings are flattened into the summary so the worker sees them without
// a second round trip.
function verdictBody(body, fallback) {
  if (body?.verdict !== "PASS" && body?.verdict !== "FAIL") {
    return {
      verdict: "FAIL",
      summary: `Review unverified. ${fallback.slice(0, 1800)}. Verify the excerpt manually or retry once the review is available.`,
      findings: [],
    };
  }
  const findings = Array.isArray(body?.findings) ? body.findings : [];
  const rendered = findings
    .map((finding) => {
      const detail = String(finding?.detail || "").trim();
      const fix = String(finding?.required_fix || "").trim();
      return `- [${finding?.category || "unverified"}] ${detail}${fix ? ` Required fix: ${fix}` : ""}`;
    })
    .join("\n")
    .slice(0, 2000);
  const summary = String(body?.summary || fallback).slice(0, 2000);
  return {
    verdict: body.verdict,
    summary: rendered ? `${summary}\n${rendered}` : summary,
    findings,
  };
}

function tool(name, description, properties, required, execute, outputKeys) {
  const keys = outputKeys || ["approved", "feedback", "stage"];
  const outputProperties = {};
  for (const key of keys) {
    outputProperties[key] = { type: outputTypeOf(key) };
  }
  return {
    name,
    description,
    parameters: {
      type: "object",
      properties,
      required,
      additionalProperties: false,
    },
    output: {
      schema: {
        type: "object",
        properties: outputProperties,
        additionalProperties: false,
      },
      render(_args, value) {
        return [{ type: "text", text: renderToolValue(value) }];
      },
    },
    execute(args, run) {
      return scopeStore.run(scopeHeadersFromAgent(run?.agent), () => execute(args, run));
    },
  };
}

function outputTypeOf(key) {
  if (["pass", "aligned", "approved", "ok"].includes(key)) return "boolean";
  if (key === "findings") return "array";
  // dsh-tools accepts a single `type` string per property; type arrays are
  // rejected at registration. steer and answer are plain strings now, with
  // "" standing in for "no value", so every other key is a string too.
  return "string";
}

export function renderToolValue(value) {
  const bits = [];
  for (const key of ["pass", "aligned", "approved", "ok", "verdict", "classification"]) {
    const item = value?.[key];
    if (typeof item === "boolean" || typeof item === "string") bits.push(`${key}=${item}`);
  }
  // witness_consult must surface the judge's typed answer; the fallback text
  // block below only carries the reason.
  if (
    typeof value?.answer === "string" ||
    typeof value?.answer === "number" ||
    typeof value?.answer === "boolean"
  ) {
    bits.push(`answer=${value.answer}`);
  }
  if (typeof value?.kind === "string" && value.kind) bits.push(`kind=${value.kind}`);
  if (value?.stage) bits.push(`stage=${value.stage}`);
  const steer = typeof value?.steer === "string" ? value.steer.trim() : "";
  const primary = String(
    value?.feedback || value?.summary || value?.reason || value?.pinned_prompt || "",
  ).trim();
  const text = steer
    ? primary && steer !== primary
      ? `${primary.slice(0, 2000)}\n${steer.slice(0, 1400)}`
      : steer.slice(0, 3500)
    : primary.slice(0, 3500);
  return `${bits.join(" ")} ${text}`.trim().slice(0, 4000);
}

function workspaceOf() {
  return process.env.DSH_TUI_WORKSPACE_TARGET || process.cwd();
}

// `cancelled` and `infrastructure_error` only prove nothing ran when the
// engine reports that it never called subprocess.spawn and cleanup finished.
// Post-spawn cancellation or incomplete cleanup may have mutated the tree.
function isPreLaunchCheckStatus(status, processSpawned, cleanupIncomplete) {
  const value = String(status || "").toLowerCase();
  if (value === "denied" || value === "spawn_error") return true;
  if (value === "cancelled" || value === "infrastructure_error") {
    return processSpawned === false && cleanupIncomplete !== true;
  }
  return false;
}

function progressBody(exec, result, beforeDispatch, startEpoch, epochMismatch = false) {
  const name = String(exec?.name || "").toLowerCase();
  const tool = String(exec?.name || "");
  const workspace = workspaceOf();
  const callId = typeof exec?.callId === "string" ? exec.callId : null;
  const raw = typeof exec?.raw === "string" ? exec.raw : "";
  if (isCheckLogTool(name)) {
    return {
      tool,
      command: "",
      mutated: false,
      mutation: "unchanged",
      call_id: callId,
      exit_code: null,
      output_tail: "",
      raw,
      workspace,
    };
  }
  if (isCheckTool(name)) {
    const value = result?.value;
    const aborted = resultErrorCode(result) === "ABORTED_BEFORE_DISPATCH";
    if (!value || typeof value !== "object" || beforeDispatch || aborted) {
      return {
        tool,
        command: "",
        // A check that never ran cannot clear verification or count as a
        // mutation. Mark it cancelled so the proxy's check path stays inert.
        mutated: false,
        mutation: "unchanged",
        check_status: "cancelled",
        call_id: callId,
        exit_code: null,
        output_tail: "",
        raw,
        workspace,
      };
    }
    const invocation = checkInvocationFromResult(exec, value);
    let classification = null;
    try {
      classification = classifyCheckInvocation({
        program: invocation.program,
        args: invocation.args,
        workdir: invocation.workdir,
        workspace,
      });
    } catch {
      classification = null;
    }
    const mayMutate = classification?.may_mutate !== false;
    const preLaunch = isPreLaunchCheckStatus(
      value.status,
      value.process_spawned,
      value.cleanup_incomplete,
    );
    const cleanupIncomplete = value.cleanup_incomplete === true;
    const postSpawnUncertain = cleanupIncomplete ||
      ((value.status === "cancelled" || value.status === "infrastructure_error") &&
        value.process_spawned === true);
    const mutating = postSpawnUncertain ||
      (!preLaunch && value.authorization !== "denied" && mayMutate);
    const classScope = typeof classification?.verification_scope === "string"
      ? classification.verification_scope : "non_proof";
    const rawScope = typeof value.verification_scope === "string"
      ? value.verification_scope
      : (typeof value.check_scope === "string" ? value.check_scope : "");
    const checkScope = ["filtered", "non_proof"].includes(rawScope)
      ? rawScope : classScope;
    const effectiveProof = classification?.proof_eligible === true &&
      value.proof_eligible === true;
    const stale = value.freshness === "stale" || epochMismatch;
    const exitCode = typeof value.exit_code === "number" && Number.isFinite(value.exit_code)
      ? value.exit_code : null;
    const body = {
      tool,
      command: "",
      mutated: mutating,
      mutation: !mutating ? "unchanged"
        : (value.status === "passed" && value.exit_code === 0 &&
            value.cleanup_incomplete !== true ? "changed" : "unknown"),
      call_id: callId,
      exit_code: exitCode,
      output_tail: typeof value.output_tail === "string"
        ? clipUtf8Tail(value.output_tail, 1500) : "",
      check_id: typeof value.check_id === "string" ? value.check_id : null,
      check_status: typeof value.status === "string" ? value.status : null,
      check_scope: checkScope,
      proof_eligible: effectiveProof,
      zero_tests: typeof value.zero_tests === "boolean" ? value.zero_tests : null,
      process_spawned: typeof value.process_spawned === "boolean"
        ? value.process_spawned
        : null,
      cleanup_incomplete: cleanupIncomplete,
      program: invocation.program,
      args: invocation.args.slice(),
      workdir: invocation.workdir,
      check_seq: Number.isFinite(value.check_seq) ? value.check_seq : null,
      signal: typeof value.signal === "string" && value.signal ? value.signal : null,
      raw,
      workspace,
    };
    if (stale) body.stale = true;
    return body;
  }
  const command = commandOf(exec);
  const didNotRun = beforeDispatch || resultErrorCode(result) === "ABORTED_BEFORE_DISPATCH"
    || result?.value?.sandbox?.runnerFailed === true;
  const code = didNotRun ? null : result?.value?.exitCode;
  const output = resultText(result);
  return {
    tool,
    command,
    // Legacy boolean for older proxies. The mutation outcome below is the
    // authoritative changed|unknown|unchanged signal.
    mutated: EDIT_TOOLS.has(name) && result?.isError === true ? false : didMutate(exec, command),
    mutation: mutationOutcome({
      name,
      command,
      exitCode: typeof code === "number" ? code : null,
      isError: result?.isError === true,
      errorCode: resultErrorCode(result),
      beforeDispatch: didNotRun,
    }),
    call_id: callId,
    exit_code: typeof code === "number" ? code : null,
    output_tail: output.slice(-1500),
    raw,
    workspace,
  };
}

function resultErrorCode(result) {
  for (const value of [result?.error?.info?.code, result?.error?.code, result?.errorCode]) {
    if (typeof value === "string" && value.trim()) return value.trim().toUpperCase();
  }
  return "";
}

// Turn a background launch / completion into the body the proxy must see.
// The launch itself is still forwarded with exit_code null so the spawn is
// recorded; a later job_output completion is replayed as the original bash
// command and its real exit code.
function backgroundJobBody(exec, result, jobs, cap, beforeDispatch, startEpoch, epochMismatch = false) {
  const name = String(exec?.name || "").toLowerCase();
  const text = resultText(result);
  if (name === "job_output") {
    const jobId = jobIdOf(exec);
    if (jobId && jobs.has(jobId)) {
      const job = jobs.get(jobId);
      const completion = backgroundCompletion(result?.value?.job, text);
      if (!completion) return null;
      jobs.delete(jobId);
      const body = {
        tool: "bash",
        command: job.command || "",
        mutated: didMutate({ name: "bash" }, job.command),
        mutation: mutationOutcome({
          name: "bash",
          command: job.command,
          exitCode: completion.exitCode,
          isError: completion.status !== "completed",
        }),
        call_id: job.callId || null,
        exit_code: completion.exitCode,
        output_tail: text.slice(-1500),
        workspace: job.workspace || workspaceOf(),
      };
      if (job.epoch !== undefined) {
        Object.defineProperty(body, JOB_START_EPOCH, { value: job.epoch, enumerable: false });
      }
      return body;
    }
    return progressBody(exec, result, beforeDispatch, startEpoch, epochMismatch);
  }
  if (isShell(name)) {
    const value = result?.value;
    const jobId = value
      ? (["background", "promoted"].includes(value.kind) ? value.jobId : "")
      : backgroundLaunch(text);
    if (jobId) rememberBackgroundJob(jobs, cap, jobId, exec, startEpoch);
  }
  return progressBody(exec, result, beforeDispatch, startEpoch, epochMismatch);
}

function backgroundLaunch(text) {
  const match = /^\s*started background job\s+([A-Za-z0-9_.:-]+)\s*$/i.exec(String(text || ""));
  return match ? match[1] : "";
}

function backgroundCompletion(job, text) {
  if (job) return completedJob(job.status, job.detail);
  const lines = String(text || "")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const last = lines[lines.length - 1];
  if (!last) return null;
  const footer = /^\s*\[status:\s*(completed|failed|killed)(?:\s*,\s*([^\]]*))?\]\s*$/i.exec(last);
  if (!footer) return null;
  return completedJob(footer[1].toLowerCase(), footer[2]);
}

function completedJob(status, detail) {
  if (!["completed", "failed", "killed"].includes(status)) return null;
  const exit = /\bexit code:\s*(-?\d+)/i.exec(detail || "");
  if (exit) return { status, exitCode: Number(exit[1]) };
  return { status, exitCode: status === "completed" ? 0 : 1 };
}

function jobIdOf(exec) {
  const args = argsOf(exec);
  for (const key of ["job_id", "jobId", "id"]) {
    if (typeof args[key] === "string" && args[key].trim()) return args[key].trim();
  }
  return "";
}

function rememberBackgroundJob(jobs, cap, jobId, exec, startEpoch) {
  const command = commandOf(exec);
  jobs.delete(jobId);
  jobs.set(jobId, {
    command,
    workspace: workspaceOf(),
    callId: exec.callId,
    agent: exec.agent,
    epoch: startEpoch,
    verifier: verificationKind(command, 0) !== null,
  });
  while (jobs.size > cap) {
    const oldest = jobs.keys().next().value;
    if (oldest === undefined) break;
    jobs.delete(oldest);
  }
}

// Build, staging and test commands do not rewrite the source that the
// evidence describes. They are not proof either; they simply must not erase
// a prior green result. Unknown shell commands stay conservative.
const NON_SOURCE_CARGO = new Set(["build", "check", "clippy", "clean", "doc",
  "fetch", "install", "metadata", "tree", "vendor", "package", "publish"]);
const SAFE_GIT = new Set(["add", "commit", "tag", "push", "fetch", "remote",
  "status", "diff", "log", "show", "rev-parse", "rev-list", "merge-base",
  "ls-files", "blame", "branch", "grep", "ls-tree", "cat-file", "diff-tree",
  "describe", "for-each-ref", "check-ignore", "check-attr", "count-objects",
  "fsck", "version", "help", "shortlog", "whatchanged", "reflog"]);
const DESTRUCTIVE_GIT = new Set(["clean", "checkout", "switch", "restore",
  "stash", "merge", "rebase", "cherry-pick", "reset", "revert", "pull"]);

function nonWorkspaceSegment(segment) {
  const list = unwrapCommandTokens(tokens(stripSinkRedirects(segment)));
  const head = baseName(list[0] || "").toLowerCase();
  if (!head) return true;
  if (head === "cargo") {
    const sub = list[cargoIndex(list)];
    if (["test", "clippy", "check", "bench", "audit", "deny"].includes(sub)) return true;
    if (sub === "nextest") return list[2] === "run";
    if (NON_SOURCE_CARGO.has(sub)) return true;
    if (sub === "fmt") return readOnlyCargo(list);
    return false;
  }
  if (head === "git") return readOnlyGit(list) || (list[1] !== "diff" && SAFE_GIT.has(list[1]));
  if (head === "python" || head === "python3") {
    return pythonModuleReadOnly(list);
  }
  if (head === "pytest" || head === "py.test") return true;
  if (["npm", "pnpm", "yarn"].includes(head)) {
    return list[1] === "test" || list[1] === "lint" || (list[1] === "run" &&
      ["test", "check", "lint", "build", "typecheck", "types"].includes(list[2]));
  }
  if (head === "make") {
    if (list.slice(1).some((token) => MAKE_DRY_RUN.has(token))) return true;
    return ["test", "check", "build", "lint"].includes(list[1]);
  }
  if (head === "nix") return ["build", "flake", "develop", "shell"].includes(list[1]);
  if (head === "go") return ["test", "vet", "build", "list", "env"].includes(list[1]);
  if (head === "tsc") return list.includes("--noEmit");
  if (head === "curl") return !list.some((token) =>
    ["-o", "--output", "-O", "--remote-name", "-J", "--remote-header-name"].includes(token));
  if (head === "wget") return list.includes("--spider");
  if (head === "mypy" || head === "pyright" || head === "shellcheck" ||
      head === "hadolint" || head === "eslint") return !list.some((token) => token === "--fix" || token === "--write");
  if (head === "ruff") return !list.includes("--fix") &&
    (list[1] === "check" || (list[1] === "format" && list.includes("--check")));
  if (head === "black") return list.includes("--check") || list.includes("--diff");
  if (head === "rustfmt") return checkFlag(list.slice(1));
  if (head === "gofmt") return list.includes("--check") || list.includes("-l") || list.includes("-d");
  if (head === "prettier") return list.includes("--check") || list.includes("-c");
  if (head === "just") return ["test", "check", "lint"].includes(list[1]);
  if (["dotnet", "mvn", "gradle"].includes(head)) return ["test", "build", "check"].includes(list[1]);
  return false;
}

function nonWorkspaceCommand(command) {
  if (hasShellSubstitution(command)) return false;
  const cleaned = stripSinkRedirects(command);
  const parts = andParts(cleaned);
  if (parts) {
    return parts.every((part) => !part.trim() || nonWorkspaceSegment(part) ||
      (!hasUnquotedGtOrBg(part) && readOnlySegment(part)));
  }
  const stages = [];
  for (const group of pipelineGroups(cleaned)) {
    for (const stage of splitStages(group)) stages.push(stage);
  }
  if (!stages.length) return false;
  let sawVerifier = false;
  for (const stage of stages) {
    if (nonWorkspaceSegment(stage)) {
      sawVerifier ||= segmentVerifier(stripSinkRedirects(stage), 0);
      continue;
    }
    if (!hasUnquotedGtOrBg(stage) && readOnlySegment(stage)) continue;
    return false;
  }
  return sawVerifier;
}

function pythonModuleReadOnly(list) {
  if (list[1] !== "-m") return false;
  const module = list[2];
  const rest = list.slice(3);
  const collectOnly = rest.some((token) =>
    ["--collect-only", "--co", "--setup-plan", "--fixtures"].includes(token));
  if (["pytest", "unittest"].includes(module)) return !collectOnly;
  if (module === "mypy") return true;
  if (module === "black") return rest.includes("--check") || rest.includes("--diff");
  if (module === "ruff") {
    if (rest.includes("--fix") || rest.includes("--fix-only")) return false;
    if (rest[0] === "format") return rest.includes("--check");
    return rest[0] === "check";
  }
  return false;
}

function knownSourceWriter(command) {
  return splitSegments(command).some(sourceWriterSegment);
}

function sourceWriterSegment(command) {
  const list = unwrapCommandTokens(tokens(stripSinkRedirects(command)));
  const head = baseName(list[0] || "").toLowerCase();
  if (head === "cargo") {
    const sub = list[cargoIndex(list)];
    if (["update", "install", "vendor"].includes(sub)) return true;
    if (sub === "fmt" && !readOnlyCargo(list)) return true;
  }
  if ((head === "python" || head === "python3") && list[1] === "-m") {
    const module = list[2];
    const rest = list.slice(3);
    if (module === "black") return !rest.includes("--check") && !rest.includes("--diff");
    if (module === "ruff") {
      return rest.includes("--fix") || rest.includes("--fix-only") ||
        (rest[0] === "format" && !rest.includes("--check"));
    }
  }
  if (head === "git" && (DESTRUCTIVE_GIT.has(list[1]) ||
      (list[gitIndex(list)] === "diff" && !readOnlyGit(list)))) return true;
  if (head === "rustfmt") return !checkFlag(list.slice(1));
  if (head === "gofmt") return list.includes("-w");
  if (head === "black") return !list.includes("--check") && !list.includes("--diff");
  if (head === "ruff" && !list.includes("--check") &&
      (list[1] === "format" || list.includes("--fix"))) return true;
  if (head === "prettier") return list.includes("--write") || list.includes("-w");
  return false;
}

function nodeCheckSegment(rawList) {
  if (rawList.length !== 3 || baseName(rawList[0]) !== "node") return false;
  return (rawList[1] === "--check" || rawList[1] === "-c") &&
    rawList[2].length > 0 && !rawList[2].startsWith("-");
}

function scratchCleanupRoots(rawTmp) {
  const tmpRoots = ["/tmp"];
  let scratchDir = null;
  if (typeof rawTmp === "string" && rawTmp.length > 0 && !rawTmp.includes("\0") &&
      posixPath.isAbsolute(rawTmp) && !rawTmp.split("/").includes("..")) {
    const normTmp = posixPath.normalize(rawTmp).replace(/\/+$/, "") || "/";
    const segments = normTmp.split("/").filter(Boolean);
    if (normTmp !== "/" && normTmp !== "/tmp" && normTmp !== "/var/tmp" && segments.length >= 2) {
      tmpRoots.push(normTmp);
      const parentDir = posixPath.dirname(normTmp);
      if (posixPath.basename(normTmp) === "tmp" && posixPath.basename(parentDir) === "scratch" &&
          parentDir.split("/").filter(Boolean).length >= 3 && parentDir !== "/var/tmp") {
        scratchDir = parentDir;
      }
    }
  }
  return { tmpRoots, scratchDir };
}

function scratchCleanup(command) {
  const match = /^rm[ \t]+(?:-f[ \t]+)?(?:--[ \t]+)?(\/[\w./-]+(?:[ \t]+\/[\w./-]+)*)$/.exec(command.trim());
  if (!match) return false;
  const { tmpRoots, scratchDir } = scratchCleanupRoots(process.env.TMPDIR);
  const ws = workspaceOf();
  let realWs = ws;
  try {
    realWs = realpathSync(ws);
  } catch {
    // Workspace may be virtual in unit tests; lexical check below still applies.
  }
  return match[1].split(/[ \t]+/).every((target) => {
    if (target.endsWith("/") || target.includes("\0") || target.split("/").includes("..") ||
        posixPath.normalize(target) !== target) {
      return false;
    }
    const base = posixPath.basename(target);
    if (!base.endsWith(".log") || base.length <= 4) return false;
    const parent = posixPath.dirname(target);
    const inScratch = scratchDir !== null && parent === scratchDir;
    const inTmp = tmpRoots.some((root) => target.startsWith(root + "/"));
    if ((!inScratch && !inTmp) ||
        !targetOutsideWorkspace(target, ws) ||
        (realWs !== ws && !targetOutsideWorkspace(target, realWs))) {
      return false;
    }
    try {
      if (realpathSync(parent) !== parent) return false;
    } catch {
      return false;
    }
    try {
      const info = lstatSync(target);
      if (info.isSymbolicLink() || !info.isFile()) return false;
    } catch (error) {
      if (error?.code !== "ENOENT") return false;
    }
    return true;
  });
}

function temporaryOutput(target) {
  const text = String(target || "");
  const tmp = process.env.TMPDIR || "/tmp";
  return text === "/dev/null" || text.startsWith("/tmp/") || text.startsWith(tmp + "/") ||
    /(?:^|\/)(?:target|node_modules|dist|build)\//.test(text);
}

function safeOutputRedirectTarget(target) {
  const text = String(target || "").replace(/^['"]|['"]$/g, "");
  if (!text) return true;
  if (temporaryOutput(text)) return true;
  return text === "log" || /(?:^|\/)[^/]*\.(?:log|out|txt)$/i.test(text);
}

function unsafeOutputRedirect(command) {
  const targets = redirectWriteTargets(String(command || ""));
  return targets.some(target => !safeOutputRedirectTarget(target));
}

// A concrete workspace write, not merely a successful command. The proxy's
// changed|unknown|unchanged field remains the protocol signal; diagnostics
// use this stricter predicate so a build or `git add` cannot erase proof.
export function workspaceWrite(name, body) {
  const tool = String(name || body?.tool || "").toLowerCase();
  if (EDIT_TOOLS.has(tool) || writeLikeName(tool)) return body?.mutation !== "unchanged";
  if (!isShell(tool)) {
    if (body?.mutated === true) return true;
    // An unknown non-shell tool may be an MCP copy/upload/migrate. Known
    // read-only tools are exempt; everything else is a possible writer so
    // stale proof cannot survive it.
    return !readOnlyToolName(tool);
  }
  const command = String(body?.command || "");
  if (!command.trim()) return false;
  // A call denied before dispatch or aborted has no workspace effect even if
  // its command text would write; the authoritative outcome is unchanged.
  if (body?.mutation === "unchanged") return false;
  if (scratchCleanup(command)) return false;
  if (unsafeOutputRedirect(command)) return true;
  if (knownSourceWriter(command)) return true;
  if (isReadOnlyPythonCommand(command)) return false;
  if (isPythonInvocation(command) && verificationKind(command, body?.exit_code) === null) return true;
  const targets = shellWriteTargets(stripSinkRedirects(command)) || [];
  if (targets.some((target) => !temporaryOutput(target))) return true;
  // A proven build/test/staging command does not rewrite the source. Every
  // other successful command is still treated as a possible writer; this is
  // conservative, but it prevents an unknown generator from hiding a stale
  // green result.
  if (nonWorkspaceCommand(command)) return false;
  if (verificationKind(command, body?.exit_code) !== null) return false;
  return body?.mutation !== "unchanged";
}

export function didMutate(exec, command) {
  const name = String(exec?.name || "").toLowerCase();
  if (EDIT_TOOLS.has(name) || writeLikeName(name)) return true;
  if (!isShell(name) || !command || !command.trim()) return false;
  if (scratchCleanup(command)) return false;
  if (unsafeOutputRedirect(command)) return true;
  if (knownSourceWriter(command)) return true;
  if (isReadOnlyPythonCommand(command)) return false;
  if (isPythonInvocation(command)) return true;
  return !readOnlyShell(command);
}

// One changed|unknown|unchanged classification for the local reminder state
// and the proxy. A failed write may still have landed, so only a clean exit
// or a proven pre-write refusal lets us be certain about the tree.
export function mutationOutcome(note) {
  const name = String(note?.name || "").toLowerCase();
  const command = String(note?.command || "");
  const exitCode = note?.exitCode;
  const isError = note?.isError === true;
  const errorCode = String(note?.errorCode || "").trim().toUpperCase();
  if (note?.beforeDispatch || errorCode === "ABORTED_BEFORE_DISPATCH") return "unchanged";
  if (EDIT_TOOLS.has(name)) {
    if (!isError) return "changed";
    return name === "edit" && PRE_WRITE_EDIT_CODES.has(errorCode) ? "unchanged" : "unknown";
  }
  if (!isShell(name)) {
    if (note?.mutated === true || writeLikeName(name)) return isError ? "unknown" : "changed";
    return "unchanged";
  }
  // A designated verifier is a check, not a mutation. Keep its pass/fail
  // semantics for both success and failure, including background replay.
  if (verificationKind(command, 0) !== null) return "unchanged";
  if (!didMutate(note, command)) return "unchanged";
  return exitCode === 0 ? "changed" : "unknown";
}

function userNotice(text) {
  const raw = String(text).replace(/\s+/g, " ").trim();
  const flat = (raw.startsWith("[witness]") ? raw : `[witness] ${raw}`).slice(0, 4000);
  const summary = flat.length > 117 ? `${flat.slice(0, 117)}...` : flat;
  return Object.freeze({
    id: randomUUID(),
    role: "user",
    content: Object.freeze([{ type: "text", text: flat }]),
    source: Object.freeze({ kind: "witness-bridge", form: "notice", summary }),
  });
}

function clipUtf8(value, maxBytes) {
  const text = String(value || "");
  if (maxBytes <= 0 || !text) return "";
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  let end = 0;
  let bytes = 0;
  for (const ch of text) {
    const len = Buffer.byteLength(ch, "utf8");
    if (bytes + len > maxBytes) break;
    bytes += len;
    end += ch.length;
  }
  return text.slice(0, end);
}

function clipUtf8Tail(value, maxBytes) {
  const text = String(value || "");
  if (maxBytes <= 0 || !text) return "";
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  let bytes = 0;
  const out = [];
  for (const ch of Array.from(text).reverse()) {
    const len = Buffer.byteLength(ch, "utf8");
    if (bytes + len > maxBytes) break;
    bytes += len;
    out.push(ch);
  }
  return out.reverse().join("");
}

function isFsOrSearchTool(name) {
  return FS_SEARCH_TOOLS.has(String(name || "").toLowerCase());
}

function fsOperands(exec) {
  const args = argsOf(exec);
  const out = [];
  for (const key of ["path", "file_path", "filePath", "notebook_path", "file", "glob", "target", "dir", "directory"]) {
    if (typeof args[key] === "string" && args[key].trim()) {
      out.push(args[key].trim());
    }
  }
  for (const key of ["paths", "files"]) {
    if (Array.isArray(args[key])) {
      for (const item of args[key]) {
        if (typeof item === "string" && item.trim()) out.push(item.trim());
      }
    }
  }
  const toolName = String(exec?.name || "").toLowerCase();
  if (toolName === "apply_patch" || toolName === "applypatch") {
    for (const key of ["patch", "input"]) {
      if (typeof args[key] === "string") {
        for (const line of args[key].split(/\r?\n/)) {
          for (const prefix of [
            "*** Add File: ",
            "*** Update File: ",
            "*** Delete File: ",
            "*** Move to: ",
          ]) {
            if (line.startsWith(prefix)) {
              const rest = line.slice(prefix.length).trim();
              if (rest) out.push(rest);
            }
          }
        }
      }
    }
  }
  if (out.length === 0 && typeof args.command === "string" && args.command.trim()) {
    out.push(args.command.trim());
  }
  return out;
}

function commandOf(exec) {
  const args = argsOf(exec);
  for (const key of ["command", "cmd", "script"]) {
    if (typeof args[key] === "string") return args[key];
  }
  return "";
}

// The raw denied argument for the /witness/deny-log audit fingerprint (design
// A5): the shell command text for shell tools, otherwise the raw logged
// argument JSON, never sent as content — only its sha-256 and length.
function rawArgumentOf(exec) {
  if (isShell(String(exec?.name || ""))) return commandOf(exec);
  if (typeof exec?.raw === "string") return exec.raw;
  const args = argsOf(exec);
  const keys = Object.keys(args);
  return keys.length > 0 ? JSON.stringify(args) : "";
}

function argsOf(exec) {
  const value = exec?.arguments;
  if (value && typeof value === "object") return value;
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      return { command: value };
    }
  }
  return {};
}

function isShell(name) {
  return ["bash", "shell", "exec", "terminal"].includes(String(name || "").toLowerCase());
}

function isCheckTool(name) {
  return String(name || "").toLowerCase() === "run_check";
}

function isCheckLogTool(name) {
  return String(name || "").toLowerCase() === "read_check_log";
}

function resultText(result) {
  const blocks = result?.content;
  if (!Array.isArray(blocks)) return "";
  return blocks
    .map((block) => (block && block.type === "text" ? String(block.text || "") : ""))
    .join("\n");
}

function textOr(value, fallback) {
  return typeof value === "string" && value.trim() ? value : fallback;
}

// An omitted header argument inherits the witness_* tool's agent scope.
// An explicit null stays unscoped, which is what a hook without an agent does.
async function postJsonResult(base, path, body, timeoutMs, extraHeaders = scopeStore.getStore()) {
  if (!base) return { ok: false, status: 0, data: null, error: null };
  try {
    const response = await fetch(`${base}${path}`, {
      method: "POST",
      redirect: "error",
      headers: { "content-type": "application/json", ...(extraHeaders || {}) },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      let detail = "";
      try {
        detail = (await response.text()).trim();
      } catch {
        detail = "";
      }
      const error = detail
        ? `witness-proxy HTTP ${response.status}: ${detail}`
        : `witness-proxy HTTP ${response.status}`;
      return { ok: false, status: response.status, data: null, error };
    }
    return { ok: true, status: response.status, data: await response.json(), error: null };
  } catch {
    return { ok: false, status: 0, data: null, error: null };
  }
}

async function postJson(base, path, body, timeoutMs, extraHeaders) {
  const res = await postJsonResult(base, path, body, timeoutMs, extraHeaders);
  return res.ok ? res.data : null;
}

async function controlJson(base, controlToken, body, timeoutMs, scopeHeaders) {
  const headers = { ...(scopeHeaders || {}) };
  if (controlToken) headers["x-witness-control-token"] = controlToken;
  const res = await postJsonResult(
    base,
    "/witness/control",
    body,
    timeoutMs,
    Object.keys(headers).length ? headers : null,
  );
  return res.ok ? res.data : null;
}

// Await the newest config fetch without starting work. Aborting the step must
// stop the wait; the caller then sees false rather than a staged result.
async function waitForConfig(registration, signal) {
  if (signal?.aborted) return false;
  let awaited = null;
  while (true) {
    const pending = registration.inFlight;
    if (!pending || pending === awaited) return !signal?.aborted;
    awaited = pending;
    if (!signal) {
      await pending;
      continue;
    }
    let onAbort;
    const aborted = new Promise((resolve) => {
      onAbort = resolve;
      signal.addEventListener("abort", onAbort, { once: true });
    });
    try {
      await Promise.race([pending, aborted]);
    } finally {
      signal.removeEventListener("abort", onAbort);
    }
    if (signal.aborted) return false;
  }
}

function bridgeWarning(ctx, message) {
  const line = `[witness-bridge] ${message.replace(/\s+/g, " ").slice(0, 360)}`;
  if (typeof ctx.logger?.warn === "function") ctx.logger.warn(line);
  else console.warn(line);
}

// Synchronous fail-closed latch read by the launcher after worker exit so a
// lost /witness/events or /witness/accept call can never surface a stale accepted receipt.
function recordBridgeFault(registration, reason) {
  if (!registration?.statusFile || registration.faultLatched) return;
  const enforced = registration.expectedAcceptanceMode === "enforce_explicit" ||
    registration.expectRunContract === true ||
    registration.config?.acceptance_mode === "enforce_explicit" ||
    (registration.pinnedByScope && registration.pinnedByScope.size > 0);
  if (!enforced) return;
  const cleanReason = String(reason || "event_delivery_failed").replace(/[^\w.-]/g, "_").slice(0, 64) || "event_delivery_failed";
  const payloadBuf = Buffer.from(
    JSON.stringify({
      status: "infrastructure_error",
      error: cleanReason,
      ...(registration.runId ? { run_id: registration.runId } : {}),
    }) + "\n",
    "utf8",
  );
  let fd;
  try {
    fd = openSync(
      registration.statusFile,
      constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW || 0),
      0o600,
    );
    let offset = 0;
    while (offset < payloadBuf.length) {
      const written = writeSync(fd, payloadBuf, offset, payloadBuf.length - offset);
      if (written <= 0) throw new Error("short write");
      offset += written;
    }
    fsyncSync(fd);
    registration.faultLatched = true;
  } catch (err) {
    if (fd !== undefined) {
      try { closeSync(fd); } catch {}
      fd = undefined;
    }
    // Remove any pre-initialized "ok" marker so the launcher fails closed on missing status.
    try { unlinkSync(registration.statusFile); } catch {}
    console.warn(`[witness-bridge] failed to persist fault status (${err?.code || "error"}): ${cleanReason}`);
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch {}
    }
  }
}

async function loadToolConfig(base, metadata = null) {
  const headers = metadata ? { "x-witness-bridge-meta": JSON.stringify(metadata) } : undefined;
  const response = await fetch(`${base}/witness/config`, {
    redirect: "error", headers, signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const config = await response.json();
  if (!config || typeof config !== "object" || Array.isArray(config)) {
    throw new Error("expected a configuration object");
  }
  const flags = {};
  if (Object.hasOwn(config, "host_policy")) {
    const policy = config.host_policy;
    if (!Array.isArray(policy?.blocked_paths) ||
        !policy.blocked_paths.every(path => typeof path === "string" && path.startsWith("/")) ||
        !Array.isArray(policy.blocked_commands) ||
        !policy.blocked_commands.every(cmd => Array.isArray(cmd) && cmd.length &&
          cmd.every(word => typeof word === "string" && word))) throw new Error("invalid host_policy");
    flags.host_policy = policy;
  }
  if (Object.hasOwn(config, "workflow_mode")) {
    if (!["off", "staged", "advisory", "experimental-review"].includes(config.workflow_mode)) {
      throw new Error("invalid workflow_mode");
    }
    flags.workflow_mode = config.workflow_mode;
  }
  if (Object.hasOwn(config, "acceptance_mode")) {
    if (!["off", "shadow", "enforce_explicit"].includes(config.acceptance_mode)) {
      throw new Error("invalid acceptance_mode");
    }
    flags.acceptance_mode = config.acceptance_mode;
  }
  if (Object.hasOwn(config, "run_id") && config.run_id !== null) {
    if (typeof config.run_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(config.run_id)) {
      throw new Error("invalid run_id");
    }
    flags.run_id = config.run_id;
  }
  if (Object.hasOwn(config, "has_run_contract")) {
    if (typeof config.has_run_contract !== "boolean") throw new Error("invalid has_run_contract");
    flags.has_run_contract = config.has_run_contract;
  }
  for (const key of ["enable_consult_tool", "enable_doc_tools", "automatic_diagnostics", "experimental_review"]) {
    if (!Object.hasOwn(config, key)) continue;
    if (typeof config[key] !== "boolean") throw new Error(`invalid ${key}`);
    flags[key] = config[key];
  }
  // Approval assist (design C1): a closed enum reconciled like the other
  // flags, first fetch and every re-fetch. Default and unknown values are
  // "off" — no listener is registered at all, byte-identical current
  // behavior.
  if (Object.hasOwn(config, "approval_assist")) {
    flags.approval_assist = config.approval_assist === "assist" ? "assist" : "off";
  }
  if (Object.hasOwn(config, "approval_assist_max_grants")) {
    const value = config.approval_assist_max_grants;
    if (typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 1000) {
      flags.approval_assist_max_grants = value;
    }
  }
  if (Object.hasOwn(config, "approval_assist_scope")) {
    flags.approval_assist_scope = parseApprovalScopes(config.approval_assist_scope);
  } else if (Object.hasOwn(config, "approval_assist_scope_roots")) {
    // witness-proxy's /witness/config wire shape lists roots as strings. Accept it
    // alongside the config-file object shape.
    flags.approval_assist_scope = parseApprovalScopes(config.approval_assist_scope_roots);
  }
  if (Object.keys(flags).length === 0) throw new Error("no tool configuration fields");
  return flags;
}

// Scope roots must be absolute execution-world paths without NUL bytes; the
// only recognized mode is "write". An invalid entry is dropped (fail closed
// to no scope for it), a non-array value yields no scopes at all.
function parseApprovalScopes(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const entry of value) {
    if (typeof entry === "string") {
      if (!entry.startsWith("/") || entry.includes("\0")) continue;
      out.push({ root: entry, modes: ["write"] });
      continue;
    }
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    const root = entry.root;
    if (typeof root !== "string" || !root.startsWith("/") || root.includes("\0")) continue;
    const modes = Array.isArray(entry.modes) ? entry.modes : ["write"];
    if (!modes.every((mode) => mode === "write")) continue;
    out.push({ root, modes: ["write"] });
  }
  return out;
}

// --- Approval assist (design C1) -----------------------------------------
//
// The `approval/request` answerer is registered ONLY while the newest config
// fetch says approval_assist === "assist"; default and unknown values keep
// no listener at all. Answered requests must correlate with a live
// tools/pre-execute sighting for the same agent (anti-forgery); everything
// else delegates with next() so the native fail-closed answerer chain stays
// authoritative. The only grant mechanism is per-session runtime writable
// roots — allowed-once is never answered.

const PENDING_CALLS_CAP = 256;

function rememberPendingCall(registration, exec) {
  const callId = exec?.callId == null ? null : String(exec.callId);
  const agent = exec?.agent;
  if (!callId || !agent || typeof agent.id !== "string") return;
  registration.pendingCalls.set(`${agent.id}|${callId}`, {
    callId,
    agent,
    name: String(exec?.name || ""),
    args: argsOf(exec),
  });
  if (registration.pendingCalls.size > PENDING_CALLS_CAP) {
    const oldest = registration.pendingCalls.keys().next().value;
    if (oldest !== undefined) registration.pendingCalls.delete(oldest);
  }
}

function forgetPendingCall(registration, exec) {
  const callId = exec?.callId == null ? null : String(exec.callId);
  const agentId = String(exec?.agent?.id || "");
  if (!callId || !agentId) return;
  registration.pendingCalls.delete(`${agentId}|${callId}`);
}

function syncApprovalAssist(ctx, registration, flags) {
  const assist = flags?.approval_assist === "assist";
  if (!assist) {
    if (registration.approvalDisposer) {
      try {
        registration.approvalDisposer();
      } catch {
        // disposal during registry teardown is not an error
      }
      registration.approvalDisposer = null;
    }
    registration.approvalFlags = null;
    return;
  }
  const scopes = Array.isArray(flags?.approval_assist_scope) ? flags.approval_assist_scope : [];
  const maxGrants =
    typeof flags?.approval_assist_max_grants === "number" && Number.isInteger(flags.approval_assist_max_grants)
      ? flags.approval_assist_max_grants
      : 8;
  registration.approvalFlags = { scopes, maxGrants };
  if (registration.approvalDisposer) return;
  const dispose = ctx.on("approval/request", (req, next) =>
    approvalAnswer(ctx, registration, req, next).catch(() => next()),
  );
  // Older DSH contexts return no disposer; the listener then simply stays
  // for the lifetime of the context, like every other ctx.on registration.
  registration.approvalDisposer = typeof dispose === "function" ? dispose : null;
}

async function approvalAnswer(ctx, registration, req, next) {
  // (1) An aborted ask is withdrawn; answer only live pre-execute sightings.
  if (req?.signal?.aborted) return next();
  const callId = req?.callId == null ? "" : String(req.callId);
  if (!callId) return next();
  const agent = req?.agent;
  const agentId = String(agent?.id || "");
  const record = registration.pendingCalls.get(`${agentId}|${callId}`);
  if (!record) return next();

  // (2) Deterministic first: the bridge's own policy would deny execution
  // after the ask anyway, so do not spend a human prompt on it.
  const denied = localDenyDetail({ name: record.name, arguments: record.args },
    registration.config?.host_policy ?? registration.initialPolicy);
  if (denied) {
    steerOnce(agent, `Witness approval assist: the call is denied by witness-proxy policy — ${denied.message}`);
    return "rejected";
  }

  const flags = registration.approvalFlags;
  if (!flags || flags.scopes.length === 0) return next();

  // (6) Per-session runtime grant cap; grants never persist. The slot is
  // reserved SYNCHRONOUSLY at the check — a check-then-increment across
  // an await would let concurrent asks exceed the cap (security review
  // F7) — and released again whenever the answer delegates instead of
  // granting.
  const used = registration.grants.get(agentId) || 0;
  if (used >= flags.maxGrants) return next();
  registration.grants.set(agentId, used + 1);
  let reserved = true;
  const release = () => {
    if (!reserved) return;
    reserved = false;
    registration.grants.set(agentId, Math.max(0, (registration.grants.get(agentId) || 1) - 1));
  };
  const consume = () => {
    reserved = false;
  };

  const classification = classifyApprovalCall(record);
  if (!classification) {
    release();
    return next();
  }
  const { opClass, targets, unrestricted } = classification;
  const workspace = workspaceOf();
  const outside = targets.filter(
    (target) => targetOutsideWorkspace(target, workspace) && !underPlatformTemp(target),
  );
  if (outside.length === 0) {
    release();
    return next();
  }

  const covered = outside.map((target) => flags.scopes.filter((scope) => targetUnderScopeRoot(target, scope.root)));
  const allCovered = covered.every((roots) => roots.length > 0);

  // (3) Scope match without the judge: every out-of-workspace write target
  // falls under a configured scope root. The reserved slot becomes the
  // grant; registerRootPath no longer increments on its own.
  if (allCovered && opClass === "write") {
    return registerRootPath(ctx, registration, agent, agentId, covered.flat(), next, release, consume);
  }
  // (4) An unrestricted escalation (bash asking for the widest sandbox mode)
  // is never granted on its justification text: full scope parse takes the
  // register-root path above, everything else delegates to the human.
  if (unrestricted) {
    release();
    return next();
  }

  // (5) Ambiguous only: partially in scope, or a delete/exec operation. The
  // payload is bounded and sanitized — no command text, no justification.
  const assessed = await assessApprovalCall(registration, record, opClass, outside, flags);
  // A cancellation that landed mid-assess withdraws the ask: the late
  // answer would be discarded by the seam anyway, so nothing is granted
  // (security review F7).
  if (req?.signal?.aborted) {
    release();
    return next();
  }
  if (!assessed) {
    release();
    return next();
  }
  const matchRoots = flags.scopes.filter((scope) => outside.some((target) => targetUnderScopeRoot(target, scope.root)));
  if (matchRoots.length === 0) {
    release();
    return next();
  }
  return registerRootPath(ctx, registration, agent, agentId, matchRoots, next, release, consume);
}

function registerRootPath(ctx, registration, agent, agentId, scopes, next, release, consume) {
  const session = agent?.session;
  if (!session || !ctx?.sandboxPolicy || typeof ctx.sandboxPolicy.registerWritableRoot !== "function") {
    release();
    return next();
  }
  // The primitive only rejects relative/NUL paths and defers physical
  // validation to the enforcing host, so the bridge lstat-validates each
  // judged root itself: a grant is never claimed for a missing directory
  // or a symlink, because the corrective steer promises a working retry.
  const directories = [];
  for (const scope of scopes) {
    const dir = posixPath.normalize(scope.root);
    if (directories.includes(dir)) continue;
    let stat = null;
    try {
      stat = lstatSync(dir);
    } catch {
      stat = null;
    }
    if (!stat || !stat.isDirectory()) {
      release();
      return next();
    }
    directories.push(dir);
  }
  if (directories.length === 0) {
    release();
    return next();
  }
  const disposers = [];
  try {
    for (const dir of directories) {
      disposers.push(ctx.sandboxPolicy.registerWritableRoot(session, dir));
    }
  } catch {
    // The primitive rejects invalid roots; a failed registration must not
    // claim a working retry, so unwind and delegate to the human.
    for (const dispose of disposers) {
      try {
        dispose();
      } catch {
        // best-effort unwind only
      }
    }
    release();
    return next();
  }
  // The synchronously reserved slot becomes the grant (F7); no second
  // increment here.
  consume();
  steerOnce(
    agent,
    `Witness approval assist: write access to ${directories.join(", ")} is granted for this session. Retry the same call WITHOUT the sandbox escalation (do not set sandbox_permissions); it will run fenced to the granted directories.`,
  );
  return "rejected";
}

// The judge assess is a strict binary contract: only a clean match === true
// takes the register-root path; timeout, 503, malformed bodies, and
// match === false all delegate with next().
async function assessApprovalCall(registration, record, opClass, outside, flags) {
  const base = registration.base;
  if (!base) return false;
  // The route is control-token-protected: the token rides along or the
  // proxy 403s the assess and the call fails closed to the human.
  const headers = scopeHeadersFromAgent(record.agent) || {};
  if (registration.controlToken) headers["x-witness-control-token"] = registration.controlToken;
  const body = await postJson(
    base,
    "/witness/approval-assess",
    {
      tool: String(record.name || ""),
      operation_class: opClass,
      targets: outside.slice(0, 16).map((target) => clipUtf8(target, 300)),
      scope_roots: flags.scopes.map((scope) => scope.root).slice(0, 16),
    },
    MODEL_TIMEOUT_MS,
    Object.keys(headers).length ? headers : null,
  );
  return body !== null && body !== undefined && body.match === true;
}

function steerOnce(agent, text) {
  try {
    if (agent && typeof agent.steer === "function") agent.steer(userNotice(text));
  } catch {
    // A steer failure must never break the approval answer.
  }
}

// One assisted call's operation class and write targets. Bash write targets
// are parsed conservatively; an unparseable command returns null so the ask
// delegates to the human answerer instead of guessing.
function classifyApprovalCall(record) {
  const name = String(record.name || "").toLowerCase();
  const args = record.args || {};
  if (isShell(name)) {
    const command = String(args.command || "");
    const targets = shellWriteTargets(command);
    if (targets === null) return null;
    return {
      opClass: hasDeletionStage(command) ? "delete" : targets.length > 0 ? "write" : "exec",
      targets,
      unrestricted: args.sandbox_permissions === "danger-full-access",
    };
  }
  if (EDIT_TOOLS.has(name)) {
    return { opClass: "write", targets: fsOperands({ name, arguments: args }), unrestricted: false };
  }
  return null;
}

const WRITE_TARGET_HEADS = new Set([
  "rm",
  "rmdir",
  "unlink",
  "shred",
  "truncate",
  "touch",
  "mkdir",
  "mv",
  "cp",
  "install",
  "tee",
  "dd",
  "rsync",
]);
const IGNORABLE_HEADS = new Set([
  "ls",
  "cat",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "head",
  "tail",
  "wc",
  "stat",
  "file",
  "echo",
  "printf",
  "sort",
  "uniq",
  "which",
  "readlink",
  "true",
  "false",
  "pwd",
  "cd",
  "basename",
  "dirname",
  "command",
  "xargs",
]);

// Conservative write-target extraction for approval scoping. Returns null
// when a stage cannot be pinned to explicit targets (unknown commands,
// shell-fed deletions); an empty array means "no write targets found".
function shellWriteTargets(command) {
  const targets = [];
  let unparseable = false;
  for (const group of pipelineGroups(command)) {
    for (const stage of splitStages(group)) {
      for (const redirect of redirectWriteTargets(stage)) targets.push(redirect);
      const list = unwrapCommandTokens(tokens(stage));
      const head = baseName(list[0] || "").toLowerCase();
      if (!head) continue;
      if (head === "find") {
        if (findHasRemovalPredicate(list)) targets.push(...findPathOperands(list));
        continue;
      }
      if (head === "sed") {
        if (list.slice(1).includes("-i") || list.slice(1).includes("--in-place") || list.slice(1).includes("-i.bak")) {
          for (const token of list.slice(1)) {
            if (!token.startsWith("-")) targets.push(token);
          }
        }
        continue;
      }
      if (head === "awk") {
        if (list.slice(1).includes("-i") || list.slice(1).includes("--in-place")) {
          for (const token of list.slice(1)) {
            if (!token.startsWith("-")) targets.push(token);
          }
        }
        continue;
      }
      if (head === "xargs") {
        const inner = xargsCommand(list);
        if (inner !== null) {
          const innerHead = baseName(inner[0] || "").toLowerCase();
          if (innerHead !== "rm") continue;
          const explicit = inner.slice(1).filter((t) => !t.startsWith("-"));
          if (explicit.length === 0) unparseable = true;
          else targets.push(...explicit);
        }
        continue;
      }
      if (WRITE_TARGET_HEADS.has(head)) {
        for (const token of list.slice(1)) {
          if (token.startsWith("-")) continue;
          if (token === "=") continue;
          targets.push(token);
        }
        if (head === "dd") {
          for (let i = 1; i < list.length; i += 1) {
            if (list[i].startsWith("of=")) targets.push(list[i].slice(3));
          }
        }
        continue;
      }
      if (IGNORABLE_HEADS.has(head)) continue;
      // Unknown command head: its operands may or may not be writes; the
      // conservative answer is "cannot parse", which delegates to the human.
      const operands = list.slice(1).filter((token) => !token.startsWith("-"));
      if (operands.length > 0) unparseable = true;
    }
  }
  if (unparseable) return null;
  return targets;
}

function redirectWriteTargets(stage) {
  const out = [];
  const scanner = new QuoteScanner();
  for (let i = 0; i < stage.length; ) {
    const ch = stage[i];
    const { ctx, next } = scanner.step(stage, i);
    if (ctx === "plain" && ch === ">") {
      const match = stage.slice(i).match(/^>+?\s*([^\s;|&)]+)/);
      if (match) out.push(match[1]);
    }
    i = next;
  }
  return out;
}

function hasDeletionStage(command) {
  for (const group of pipelineGroups(command)) {
    for (const stage of splitStages(group)) {
      const list = unwrapCommandTokens(tokens(stage));
      const head = baseName(list[0] || "").toLowerCase();
      if (head === "rm" || head === "rmdir" || head === "unlink" || head === "shred") return true;
      if (head === "find" && findHasRemovalPredicate(list)) return true;
      if (head === "xargs") {
        const inner = xargsCommand(list);
        if (inner !== null && baseName(inner[0] || "").toLowerCase() === "rm") return true;
      }
    }
  }
  return false;
}

function targetUnderScopeRoot(target, root) {
  const text = String(target || "");
  const normalizedRoot = posixPath.normalize(String(root || ""));
  if (!text.startsWith("/") || !normalizedRoot.startsWith("/")) return false;
  const normalized = posixPath.normalize(text);
  if (normalized === normalizedRoot) return true;
  return normalized.startsWith(normalizedRoot === "/" ? "/" : `${normalizedRoot}/`);
}

function tokens(command) {
  const out = [];
  let current = "";
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const ch = command[i];
    const { ctx, origin, next } = scanner.step(command, i);
    if (ctx === "plain") {
      if (/\s/.test(ch)) {
        if (current) {
          out.push(current);
          current = "";
        }
      } else {
        current += ch;
      }
    } else if (ctx === "single" || ctx === "double") {
      current += ch;
    } else if (ctx === "escaped") {
      if (origin === QUOTE_ANSI_C) {
        if (ch === "'" || ch === "\\") current += ch;
        else current += `\\${ch}`;
      } else if (origin === QUOTE_DOUBLE) {
        if (['"', "\\", "$", "`"].includes(ch)) current += ch;
        else current += `\\${ch}`;
      } else {
        current += ch;
      }
    }
    i = next;
  }
  if (current) out.push(current);
  return out;
}

function baseName(token) {
  const parts = String(token).split(/[/\\]/);
  return parts[parts.length - 1] || "";
}

function isEnvAssignment(token) {
  const eq = token.indexOf("=");
  if (eq <= 0) return false;
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(token.slice(0, eq));
}

// One `env` split-string argument: either the value is attached to the same
// token (`-Sfoo`, `--split-string=foo`, `-iSfoo`) or it is the next token.
function envSplitArg(arg) {
  if (arg === "--split-string") return { attached: false, value: null };
  if (arg.startsWith("--split-string=")) {
    return { attached: true, value: arg.slice("--split-string=".length) };
  }
  if (arg === "-S") return { attached: false, value: null };
  if (!arg.startsWith("-") || arg.startsWith("--")) return null;
  const rest = arg.slice(1);
  if (!rest) return null;
  for (let i = 0; i < rest.length; i += 1) {
    const ch = rest[i];
    if (ch === "S") {
      const tail = rest.slice(i + 1);
      return tail ? { attached: true, value: tail } : { attached: false, value: null };
    }
    // These take the rest of the token as their own value, so a later `S`
    // is not a split-string flag (`-uS` unsets a variable named S).
    if (ch === "u" || ch === "C" || ch === "P") return null;
  }
  return null;
}

// Re-create the argv boundary `tokens()` removed. Trailing `env -S` operands
// are already-parsed arguments, not split-string text, so quoting each one
// keeps `sh -c` scripts (`env -S "sh -c" 'rm -rf ~/'`) and other
// space-containing operands intact when the payload is scanned again.
function singleQuote(token) {
  let quoted = "'";
  for (const ch of String(token)) {
    quoted += ch === "'" ? "'\\''" : ch;
  }
  return `${quoted}'`;
}

// The reconstructed command behind `env -S` / `env --split-string`, if
// present. The split string is a command line of its own, so unwrapping
// `env` would hide the real command from every scanner; callers inspect this
// payload instead. Trailing tokens after the split-string argument belong to
// that command too (`env -S cat ~/.ssh/id_rsa`), so they are recombined and
// single-quoted: the split-string value is shell text, the operands are not.
function envSplitStringCommand(list) {
  const unwrapped = unwrapCommandTokens(list);
  if (baseName(unwrapped[0] || "") !== "env") return null;
  for (let i = 1; i < unwrapped.length; i += 1) {
    const arg = unwrapped[i];
    if (arg === "--") return null;
    const split = envSplitArg(arg);
    if (split) {
      const parts = [];
      if (split.attached) {
        parts.push(split.value);
        parts.push(...unwrapped.slice(i + 1).map(singleQuote));
      } else {
        if (i + 1 >= unwrapped.length) return null;
        parts.push(unwrapped[i + 1]);
        parts.push(...unwrapped.slice(i + 2).map(singleQuote));
      }
      return parts.join(" ");
    }
    if (["-u", "-C", "-P", "--unset", "--chdir"].includes(arg)) {
      i += 1;
      continue;
    }
    if (arg.startsWith("-") || isEnvAssignment(arg)) continue;
    return null;
  }
  return null;
}

function unwrapCommandTokens(list) {
  let slice = list;
  while (slice.length > 0) {
    const first = slice[0];
    if (isEnvAssignment(first)) {
      slice = slice.slice(1);
      continue;
    }
    const head = baseName(first);
    if (head === "sudo") {
      let i = 1;
      const valFlags = new Set(["-u", "-g", "-p", "-C", "-h", "-r", "-t", "-T", "-R", "-D", "-U"]);
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (valFlags.has(arg)) {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-") || isEnvAssignment(arg)) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "command") {
      let i = 1;
      let queryOnly = false;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (arg === "-p") {
          i += 1;
          continue;
        }
        if (arg.startsWith("-") && (arg.toLowerCase() === "-v" || arg.includes("v") || arg.includes("V"))) {
          queryOnly = true;
          break;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        break;
      }
      if (!queryOnly && i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "env") {
      let i = 1;
      const valFlags = new Set(["-u", "-C", "-P", "--unset", "--chdir"]);
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (envSplitArg(arg)) {
          // The split string carries the real command; leave `env` intact
          // so the payload is inspected directly.
          return slice;
        }
        if (valFlags.has(arg)) {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-") || isEnvAssignment(arg)) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "exec") {
      let i = 1;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (arg === "-a") {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "nohup" || head === "time") {
      if (slice.length > 1) {
        slice = slice.slice(1);
        continue;
      }
      return slice;
    }
    // `setsid` prefixes the real command (security review F6: the docs
    // claimed it was unwrapped while neither side did); its few flags take
    // no separate values.
    if (head === "setsid") {
      let i = 1;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "nice") {
      let i = 1;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (arg === "-n" || arg === "--adjustment") {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "timeout") {
      let i = 1;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (["-k", "-s", "--kill-after", "--signal"].includes(arg)) {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        i += 1;
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    return slice;
  }
  return slice;
}

function nestedShellCScript(list) {
  const head = baseName(list[0] || "");
  if (!["sh", "bash", "dash", "zsh"].includes(head)) return null;
  let sawC = false;
  let i = 1;
  while (i < list.length) {
    const arg = list[i];
    if (arg === "--") {
      i += 1;
      break;
    }
    if (arg === "-o" || arg === "+o") {
      i += 2;
      continue;
    }
    if (arg.startsWith("-") && !arg.startsWith("--") && arg.length > 1) {
      if (arg.slice(1).includes("c")) sawC = true;
      i += 1;
      continue;
    }
    break;
  }
  return sawC && i < list.length ? list[i] : null;
}

function extractSubstitutions(command) {
  const out = [];
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const ch = command[i];
    const { ctx, next } = scanner.step(command, i);
    const active = ctx === "plain" || ctx === "double";
    if (
      active &&
      (ch === "$" || (ctx === "plain" && (ch === "<" || ch === ">"))) &&
      command[i + 1] === "("
    ) {
      const res = scanParenSub(command, i + 2);
      if (res) {
        out.push(res.inner);
        i = res.next;
        continue;
      }
    }
    if (active && ch === "`") {
      const res = scanBacktickSub(command, i + 1);
      if (res) {
        out.push(res.inner);
        i = res.next;
        continue;
      }
    }
    i = next;
  }
  return out;
}

function scanParenSub(command, start) {
  let depth = 1;
  const scanner = new QuoteScanner();
  for (let i = start; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      const ch = command[i];
      if (ch === "(") depth += 1;
      else if (ch === ")") {
        depth -= 1;
        if (depth === 0) return { inner: command.slice(start, i), next: i + 1 };
      }
    }
    i = next;
  }
  return null;
}

function scanBacktickSub(command, start) {
  let escaped = false;
  for (let i = start; i < command.length; i += 1) {
    const ch = command[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "`") return { inner: command.slice(start, i), next: i + 1 };
  }
  return null;
}

function forcePush(command) {
  for (const segment of splitSegments(command)) {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    if (baseName(unwrapped[0] || "") !== "git") continue;
    const pushAt = unwrapped.findIndex((token, index) => index > 0 && token === "push");
    if (pushAt < 0) continue;
    for (const token of unwrapped.slice(pushAt + 1)) {
      if (token === "--") break;
      if (
        token === "--force" ||
        token === "--force-with-lease" ||
        token.startsWith("--force-with-lease=") ||
        token === "-f" ||
        (token.startsWith("-") && !token.startsWith("--") && token.includes("f"))
      ) {
        return true;
      }
    }
  }
  return false;
}

function blockedCommand(command, host) {
  for (const segment of splitSegments(command)) {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    const head = baseName(unwrapped[0] || "");
    const args = unwrapped.slice(1);
    if (host.blocked_commands.some(([program, ...words]) =>
      head === program && (!words.length || args.some((_, i) =>
        words.every((word, j) => args[i + j] === word))))) return true;
  }
  return false;
}

// Design A2: an environment dump is denied only when secret VALUES can reach
// the output. A bare `env` (or one piped through value-preserving stages)
// still dumps values, so it stays denied. A pipeline is allowed only when it
// provably strips values before output (a tiny explicit allow-list of
// name-only extractors) or filters the listing to explicitly non-secret name
// prefixes (fail closed on unknown prefixes). `printenv NAME` keeps the
// secret-name check; `echo`/`printf` keep the expansion check.
const ENV_NAME_PREFIXES = new Set(["DSH", "GIT", "EMAIL", "USER", "LOGNAME", "SANDBOX", "CONTAINER"]);
const ENV_PASSTHROUGH_HEADS = new Set(["sort", "cat", "head", "tail", "wc", "uniq"]);

function printsSecretEnv(command, depth = 0) {
  if (depth > 4) return false;
  for (const group of pipelineGroups(command)) {
    const stages = splitStages(group);
    let dumpAt = -1;
    for (let i = 0; i < stages.length; i += 1) {
      const list = tokens(stages[i]);
      const payload = envSplitStringCommand(list);
      if (payload !== null) {
        if (printsSecretEnv(payload, depth + 1)) return true;
        continue;
      }
      const unwrapped = unwrapCommandTokens(list);
      const head = baseName(unwrapped[0] || "").toLowerCase();
      if (!head) continue;
      if (head === "env") {
        // unwrapCommandTokens already removed any inner command, so this
        // stage is a bare dump; its downstream stages decide.
        dumpAt = i;
        continue;
      }
      if (head === "printenv") {
        const args = unwrapped.slice(1).filter((token) => !token.startsWith("-"));
        if (args.length === 0) return true;
        if (args.some((token) => secretName(token.replace(/^['"]|['"]$/g, "").replace(/^\$|\{|\}/g, "")))) {
          return true;
        }
        continue;
      }
      if ((head === "echo" || head === "printf") && segmentExpandsSecretEnv(stages[i])) {
        return true;
      }
    }
    if (dumpAt >= 0 && !envDumpIsSafe(stages.slice(dumpAt + 1))) return true;
  }
  return false;
}

// The stages after an env dump must prove the values cannot reach stdout.
// Any unrecognized stage fails closed back to the deny.
function envDumpIsSafe(downstreamStages) {
  if (downstreamStages.length === 0) return false;
  let sawStrip = false;
  let sawSafeFilter = false;
  for (const stage of downstreamStages) {
    const list = unwrapCommandTokens(tokens(stage));
    const head = baseName(list[0] || "").toLowerCase();
    if (valueStrippingStage(list)) {
      sawStrip = true;
      continue;
    }
    if (isSearchCommand(head)) {
      if (!safeEnvFilter(list, head)) return false;
      sawSafeFilter = true;
      continue;
    }
    if (ENV_PASSTHROUGH_HEADS.has(head)) continue;
    return false;
  }
  return sawStrip || sawSafeFilter;
}

// The tiny name-only extractor allow-list (design A2d): cut on the equals
// delimiter taking field 1, sed deleting from the first equals sign on, and
// the equivalent awk -F= '{print $1}' form.
function valueStrippingStage(list) {
  const head = baseName(list[0] || "").toLowerCase();
  const rest = list.slice(1);
  if (head === "cut") {
    let delimiter = false;
    let fieldOne = false;
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i];
      const next = i + 1 < rest.length ? rest[i + 1] : undefined;
      if (token === "-d=" || token === "--delimiter==") delimiter = true;
      else if ((token === "-d" || token === "--delimiter") && next === "=") delimiter = true;
      else if (token === "-f1" || token === "--fields=1") fieldOne = true;
      else if ((token === "-f" || token === "--fields") && next === "1") fieldOne = true;
      else return false;
    }
    return delimiter && fieldOne;
  }
  if (head === "sed") {
    const scripts = [];
    let sawScript = false;
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i];
      if (token === "-n" || token === "--quiet" || token === "--silent") continue;
      if (token === "-e" || token === "--expression") {
        const value = i + 1 < rest.length ? rest[i + 1] : undefined;
        if (value === undefined) return false;
        scripts.push(value);
        sawScript = true;
        i += 1;
        continue;
      }
      if (token.startsWith("-")) return false;
      if (!sawScript) {
        scripts.push(token);
        sawScript = true;
      } else return false;
    }
    return (
      scripts.length > 0 &&
      scripts.every((script) => script === "s/=.*//" || script === "s/=.*$//")
    );
  }
  if (head === "awk") {
    let fieldSep = false;
    let program = null;
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i];
      const next = i + 1 < rest.length ? rest[i + 1] : undefined;
      if (token === "-F=") fieldSep = true;
      else if ((token === "-F" || token === "--field-separator") && next === "=") fieldSep = true;
      else if (token === "-v" && next === "FS==") fieldSep = true;
      else if (token.startsWith("-")) return false;
      else if (program === null) program = token;
      else return false;
    }
    return fieldSep && program !== null && /^\{\s*print\s+\$1\s*;?\s*\}$/.test(program);
  }
  return false;
}

// A grep/rg filter on an env dump is allowed only when every alternation
// branch selects an allow-listed non-secret name prefix (design A2e).
function safeEnvFilter(list, head) {
  const patterns = [];
  let patternSeen = false;
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (token === "--") return false;
    if (token === "-f" || token === "--file" || token.startsWith("--file=")) return false;
    // An inverted match cannot be bounded from the command text: it
    // selects every line the pattern does not, so secret values can reach
    // the output. Fail closed (fixtures case e04, mirroring the Rust rule).
    if (token.startsWith("-") && /[vV]/.test(token)) return false;
    if (token === "-e" || token === "--regexp") {
      const value = list[i + 1];
      if (value === undefined) return false;
      patterns.push(value);
      patternSeen = true;
      i += 1;
      continue;
    }
    if (token.startsWith("--regexp=")) {
      patterns.push(token.slice("--regexp=".length));
      patternSeen = true;
      continue;
    }
    if (token.startsWith("-")) continue;
    if (!patternSeen) {
      patterns.push(token);
      patternSeen = true;
    }
  }
  if (patterns.length === 0) return false;
  for (const pattern of patterns) {
    for (let branch of String(pattern).split("|")) {
      // Grouping parens do not change which names a branch can select.
      branch = branch.replace(/[()]/g, "").trim();
      if (branch.startsWith("^")) branch = branch.slice(1);
      if (branch.endsWith("$")) branch = branch.slice(0, -1);
      if (!/^[A-Za-z][A-Za-z0-9_]*[=_]?$/.test(branch)) return false;
      const prefix = branch.replace(/[=_]$/, "").toUpperCase();
      if (!ENV_NAME_PREFIXES.has(prefix)) return false;
    }
  }
  return true;
}

function segmentExpandsSecretEnv(segment) {
  const scanner = new QuoteScanner();
  for (let i = 0; i < segment.length; ) {
    const ch = segment[i];
    const { ctx, next } = scanner.step(segment, i);
    if ((ctx === "plain" || ctx === "double") && ch === "$") {
      const sub = segment.slice(i + 1);
      const m = sub.match(/^\{([A-Za-z0-9_]+)/) || sub.match(/^([A-Za-z0-9_]+)/);
      if (m && secretName(m[1])) return true;
    }
    i = next;
  }
  return false;
}

function secretName(name) {
  const upper = String(name).toUpperCase();
  return (
    upper.includes("API_KEY") ||
    upper.includes("APIKEY") ||
    upper.includes("SECRET") ||
    upper.includes("TOKEN") ||
    upper.includes("PASSWORD") ||
    upper === "OPENROUTER_API_KEY" ||
    upper === "OPENCODE_GO_API_KEY" ||
    upper === "OPENCODE_API_KEY"
  );
}

function isRootish(target) {
  return ["/", "/*", "/.", "/*/", "~", "~/", "$HOME", "$HOME/", "${HOME}", "${HOME}/"].includes(
    target,
  );
}

function targetOutsideWorkspace(target, workspace) {
  const ws = String(workspace || "").trim();
  if (!ws) {
    return target.startsWith("/") || target.startsWith("~") || target.includes("..");
  }
  if (target.startsWith("~") || target.startsWith("$HOME") || target.startsWith("${HOME}")) {
    return true;
  }
  const normalizedTarget = posixPath.normalize(
    posixPath.isAbsolute(target) ? target : posixPath.join(ws, target),
  );
  const normalizedWs = posixPath.normalize(ws).replace(/\/+$/, "") || "/";
  if (normalizedTarget === normalizedWs) return false;
  const prefix = normalizedWs === "/" ? "/" : `${normalizedWs}/`;
  return !normalizedTarget.startsWith(prefix);
}

// Mass-deletion equivalents retain their separate platform temp exception.
function targetOutsideSafeArea(target, workspace) {
  return targetOutsideWorkspace(target, workspace) && !underPlatformTemp(target);
}

function underPlatformTemp(target) {
  const text = String(target || "");
  if (!text.startsWith("/")) return false;
  const normalized = posixPath.normalize(text);
  const roots = ["/tmp"];
  const rawEnvTemp = String(tmpdir() || "/tmp");
  if (!rawEnvTemp.includes("\0") && posixPath.isAbsolute(rawEnvTemp) && !rawEnvTemp.split("/").includes("..")) {
    const envTemp = posixPath.normalize(rawEnvTemp).replace(/\/+$/, "") || "/";
    if (envTemp !== "/" && envTemp !== "/tmp") roots.push(envTemp);
  }
  return roots.some((root) => normalized === root || normalized.startsWith(`${root}/`));
}

function dangerousRm(command, workspace) {
  for (const segment of splitSegments(command)) {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    if (baseName(unwrapped[0] || "") !== "rm") continue;
    let recursive = false;
    const targets = [];
    for (const token of unwrapped.slice(1)) {
      if (token === "--") continue;
      if (token.startsWith("-")) {
        if (token === "--recursive" || token === "-r" || token === "-R") recursive = true;
        else if (!token.startsWith("--") && (token.includes("r") || token.includes("R"))) {
          recursive = true;
        }
        continue;
      }
      targets.push(token);
    }
    for (const target of targets) {
      if (isRootish(target)) return true;
      if (recursive && targetOutsideWorkspace(target, workspace)) return true;
    }
  }
  return false;
}

// Design A3: the deletion equivalents of recursive forced removal — a
// recursive find with -delete or an -exec rm predicate, an rm fed by xargs
// whose input stage names outside targets, shred with its remove flag, and
// rsync-style directory-sync deletion. Each form denies only when its
// resolved targets leave the workspace AND the platform temp root. The
// overwrite/truncate class (redirection, truncate, dd, tee, install,
// mv/cp overwrite, tar extraction) stays mutating-only: the sandbox is the
// boundary there (documented gap).
function massDeletionOutside(command, workspace) {
  for (const group of pipelineGroups(command)) {
    const stages = splitStages(group);
    // An upstream stage that names outside operands feeds xargs-built
    // removal pipelines; the operand list of any head sets that fact.
    let feedOutside = false;
    for (const stage of stages) {
      const list = unwrapCommandTokens(tokens(stage));
      const head = baseName(list[0] || "").toLowerCase();
      if (head === "xargs") {
        const inner = xargsCommand(list);
        if (inner === null) continue;
        const innerHead = baseName(inner[0] || "").toLowerCase();
        const innerTargets = inner.slice(1).filter((t) => !t.startsWith("-"));
        if (innerHead !== "rm") continue;
        if (feedOutside) return true;
        if (innerTargets.some((t) => targetOutsideSafeArea(t, workspace))) return true;
        // A stdin-fed list is unbounded content: only a list inside the
        // workspace stays safe. The temp root is a safe deletion area,
        // but a list FILE there can carry arbitrary outside paths
        // (security review F4: `xargs rm < /tmp/list`).
        const redirectAt = list.indexOf("<");
        if (redirectAt !== -1) {
          const listPath = list[redirectAt + 1];
          if (listPath !== undefined && targetOutsideWorkspace(listPath, workspace)) return true;
        }
        continue;
      }
      if (head === "find") {
        const paths = findPathOperands(list);
        if (paths.some((p) => targetOutsideSafeArea(p, workspace))) {
          if (findHasRemovalPredicate(list)) return true;
          feedOutside = true;
        }
        continue;
      }
      if (head === "shred") {
        if (list.slice(1).some(isShredRemoveFlag)) {
          const targets = list.slice(1).filter((t) => !t.startsWith("-"));
          if (targets.some((t) => targetOutsideSafeArea(t, workspace))) return true;
        }
        continue;
      }
      if (head === "rsync") {
        if (list.slice(1).some((t) => t === "--delete" || t.startsWith("--delete-"))) {
          const operands = list.slice(1).filter((t) => !t.startsWith("-"));
          const dest = operands[operands.length - 1];
          if (dest !== undefined && targetOutsideSafeArea(dest, workspace)) return true;
        }
        continue;
      }
      // cat/head/tail dump file CONTENTS into the pipeline: an operand in
      // the temp root feeds unbounded entries (a worker can write outside
      // paths into a temp list and pipe them into an xargs removal), so
      // such a feeder counts as outside even though the temp root itself
      // is a safe deletion area (review F4).
      const dumper = head === "cat" || head === "head" || head === "tail";
      for (const operand of list.slice(1)) {
        if (operand.startsWith("-")) continue;
        if (targetOutsideSafeArea(operand, workspace) || (dumper && underPlatformTemp(operand))) {
          feedOutside = true;
          break;
        }
      }
    }
  }
  return false;
}

function findPathOperands(list) {
  const out = [];
  for (const token of list.slice(1)) {
    if (token === "(" || token === "!" || token === "-o" || token === "-a" || token === "-not") break;
    if (token.startsWith("-")) break;
    if (token.trim()) out.push(token);
  }
  return out;
}

function findHasRemovalPredicate(list) {
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (token === "-delete") return true;
    if (token.startsWith("-exec") || token.startsWith("-ok")) {
      const cmd = list[i + 1];
      const inner = baseName(String(cmd || "")).toLowerCase();
      if (inner === "rm" || inner === "shred") return true;
    }
  }
  return false;
}

function xargsCommand(list) {
  const rest = list.slice(1);
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i];
    if (["-I", "-n", "-P", "-s", "-E", "-d", "-L"].includes(token)) {
      i += 1;
      continue;
    }
    if (token === "-0" || token === "-r" || token === "--no-run-if-empty" || token === "--null") {
      continue;
    }
    if (token.startsWith("-")) return null;
    return rest.slice(i);
  }
  return null;
}

function isShredRemoveFlag(token) {
  return token === "-u" || token === "--remove" || token.startsWith("--remove=");
}

function isShellCommand(head) {
  return ["sh", "bash", "dash", "zsh", "fish"].includes(head);
}

function commandFetches(command) {
  return splitSegments(command).some((segment) => {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    const head = baseName(unwrapped[0] || "").toLowerCase();
    return head === "curl" || head === "wget";
  });
}

// The offending fetch-to-shell head, or null. The token path is primary and
// keeps its word-boundary fallback regex; raw substring needles do not exist
// on the bridge side (parity report, divergence D1/D2 anchor case).
function curlToShell(command, depth = 0) {
  if (depth > 4) return null;
  let sawFetch = false;
  for (const segment of splitSegments(command)) {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    const head = baseName(unwrapped[0] || "").toLowerCase();
    if (!head) continue;
    if (head === "curl" || head === "wget") {
      sawFetch = true;
      continue;
    }
    if (isShellCommand(head)) {
      if (sawFetch) return { head };
      // `sh <(curl ...)` puts the shell before the fetch, so a shell
      // segment's nested substitutions must be inspected too.
      for (const sub of extractSubstitutions(segment)) {
        const hit = commandFetches(sub) ? { head } : curlToShell(sub, depth + 1);
        if (hit) return hit;
      }
    }
  }
  const lower = command.toLowerCase();
  if (!lower.includes("|")) return null;
  const fetch = lower.includes("curl") || lower.includes("wget");
  const shell = /\|\s*(?:(?:sudo|setsid)\s+)*(?:ba|da|z|fi)?sh\b/.test(lower);
  if (!fetch || !shell) return null;
  const match = lower.match(/\|\s*(?:(?:sudo|setsid)\s+)*(?:[a-z/._-]*\/)?((?:ba|da|z|fi)?sh)\b/);
  return { head: match ? match[1] : "sh" };
}

function versionProbe(command) {
  return /^(?:cargo|rustc|rustfmt|node|python3?|git|dsh)[ \t]+(?:--version|-V)$/.test(String(command || "").trim());
}

function readOnlyShell(command) {
  if (versionProbe(command)) return true;
  if (hasShellSubstitution(command)) return false;
  const stripped = stripSinkRedirects(command).trim();
  if (!stripped || hasUnquotedGtOrBg(stripped)) return false;
  const segs = splitSegments(stripped);
  return segs.length > 0 && segs.every((seg) => readOnlySegment(seg));
}

function hasShellSubstitution(command) {
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const ch = command[i];
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      if (ch === "`" || ((ch === "$" || ch === "<" || ch === ">") && command[i + 1] === "(")) {
        return true;
      }
    } else if (ctx === "double") {
      if (ch === "`" || (ch === "$" && command[i + 1] === "(")) return true;
    }
    i = next;
  }
  return false;
}

function hasUnquotedGtOrBg(command) {
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const ch = command[i];
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      if (ch === ">") return true;
      if (ch === "&") {
        if (command[i + 1] === "&") {
          i += 2;
          continue;
        }
        return true;
      }
    }
    i = next;
  }
  return false;
}

function stripSinkRedirects(command) {
  const sinks = [
    ["&>/dev/null", false],
    ["&> /dev/null", false],
    ["2>/dev/null", true],
    ["2> /dev/null", true],
    ["1>/dev/null", true],
    ["1> /dev/null", true],
    [">/dev/null", false],
    ["> /dev/null", false],
    ["2>&1", true],
    ["1>&2", true],
  ];
  let out = "";
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      let matchedLen = 0;
      for (const [sink, digitPrefix] of sinks) {
        if (command.startsWith(sink, i)) {
          let prevOk = true;
          if (i > 0) {
            const prev = command[i - 1];
            if (digitPrefix) prevOk = !/[A-Za-z0-9_]/.test(prev);
            else if (sink.startsWith(">")) prevOk = !/[0-9&]/.test(prev);
            else prevOk = !/[A-Za-z0-9_]/.test(prev);
          }
          const nextCh = command[i + sink.length];
          const nextOk = !nextCh || /[\s;|&)]/.test(nextCh);
          if (prevOk && nextOk) {
            matchedLen = sink.length;
            break;
          }
        }
      }
      if (matchedLen > 0) {
        out += " ";
        i += matchedLen;
        continue;
      }
    }
    out += command.slice(i, next);
    i = next;
  }
  return out;
}

function readOnlySegment(segment) {
  const list = tokens(segment);
  if (list.length === 0) return false;
  const head = baseName(list[0]).toLowerCase();
  if (head === "git") return readOnlyGit(list);
  if (head === "cargo") return readOnlyCargo(list);
  if (head === "rustfmt") return checkFlag(list.slice(1));
  if (head === "set") {
    const args = list.slice(1);
    return (
      (args.length === 1 && (args[0] === "-e" || args[0] === "-u")) ||
      (args.length === 2 && (args[0] === "-o" || args[0] === "-euo") && args[1] === "pipefail")
    );
  }
  if (head === "find") {
    return !list.slice(1).some((token) => {
      const lower = token.toLowerCase();
      return (
        lower === "-delete" ||
        lower.startsWith("-exec") ||
        lower.startsWith("-ok") ||
        lower.startsWith("-fprint") ||
        lower === "-fls"
      );
    });
  }
  if (head === "rg") {
    // `rg --pre` runs an arbitrary command; that is not a read-only
    // inspection even though the search itself is.
    return !list
      .slice(1)
      .some((token) => token === "--pre" || token.startsWith("--pre="));
  }
  if (
    [
      "ls",
      "cat",
      "grep",
      "head",
      "tail",
      "pwd",
      "wc",
      "which",
      "readlink",
      "stat",
      "file",
      "cd",
      // Parity divergence D3 (design A): the inspection commands Rust
      // already recognizes (src/workflow.rs:1639-1641).
      "od",
      "hexdump",
      "strings",
      "sha256sum",
      "md5sum",
      "b2sum",
      "shasum",
    ].includes(head)
  ) {
    return true;
  }
  // `xxd in.bin out.hex` writes the second operand; `unzip -l/-p` and
  // `tar -t` are listings, extraction is not. Mirrors the Rust forms at
  // src/workflow.rs:1666-1800.
  if (head === "xxd") return readOnlyXxd(segment, list);
  if (head === "unzip") return readOnlyUnzip(list);
  if (head === "tar") return readOnlyTar(list);
  if (head === "echo") return !printsSecretEnv(segment);
  if (head === "printf") return list[0] === "printf" && !printsSecretEnv(segment) && !(list[1] || "").startsWith("-v");
  if (head === "node") return nodeCheckSegment(list);
  if (head === "sed") return readOnlySed(list);
  if (head === "command") {
    return (
      list.length >= 3 &&
      (list[1] === "-v" || list[1] === "-V") &&
      !list.slice(2).some((token) => token.startsWith("-"))
    );
  }
  if (head === "nix") {
    if (
      list.slice(1).some(
        (t) =>
          t === "--impure" ||
          t === "--expr" ||
          t.startsWith("--expr=") ||
          t === "--option" ||
          t.startsWith("--option=") ||
          t === "--write-to" ||
          t.startsWith("--write-to="),
      )
    ) {
      return false;
    }
    if (["eval", "search", "path-info"].includes(list[1])) return true;
    return list[1] === "flake" && ["metadata", "show"].includes(list[2]);
  }
  return false;
}

// Port of the Rust read_only_xxd guard (src/workflow.rs:1672-1726): the
// first file operand is input and the second is output, and operands only
// count when shell expansion cannot change how the utility sees them.
function readOnlyXxd(segment, list) {
  const scanner = new QuoteScanner();
  let index = 0;
  let wordStarted = false;
  let wordHasText = false;
  while (index < segment.length) {
    const ch = segment[index];
    const { ctx, origin, next } = scanner.step(segment, index);
    if (ctx === "plain" && /\s/.test(ch)) {
      if ((ch !== " " && ch !== "\t") || (wordStarted && !wordHasText)) return false;
      wordStarted = false;
      wordHasText = false;
    } else if (ctx === "plain" && ["$", "*", "?", "[", "{", "~"].includes(ch)) {
      return false;
    } else if (ctx === "double" && ch === "$") {
      return false;
    } else if (ctx === "escaped" && origin !== null && ch === "\n") {
      return false;
    } else if (ctx === "syntax") {
      wordStarted = true;
    } else {
      wordStarted = true;
      wordHasText = true;
    }
    index = next;
  }
  if (wordStarted && !wordHasText) return false;

  const args = list.slice(1);
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (["-a", "-b", "-C", "-E", "-e", "-h", "-i", "-p", "-ps", "-r", "-u", "-v"].includes(arg)) {
      continue;
    }
    if (["-c", "-g", "-l", "-n", "-o", "-R", "-s"].includes(arg)) {
      i += 1;
      if (i >= args.length) return false;
      continue;
    }
    if (arg === "-") return i + 1 === args.length;
    if (!arg.startsWith("-")) return i + 1 === args.length;
    if (/^-[cglos][0-9+-]/.test(arg)) continue;
    return false;
  }
  return true;
}

// Port of the Rust read_only_unzip (src/workflow.rs:1734-1755): only listing
// (`-l`) and stdout (`-p`) forms are inspections; `-d` extraction, overwrite,
// and password options stay mutating.
function readOnlyUnzip(list) {
  let listsOrPrints = false;
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (!token.startsWith("-")) continue;
    const flags = token.slice(1);
    if (flags.length === 0 || flags.startsWith("-")) return false;
    for (const flag of flags) {
      if (flag === "l" || flag === "p") listsOrPrints = true;
      else if (flag === "q") continue;
      else return false;
    }
  }
  return listsOrPrints;
}

// Port of the Rust read_only_tar (src/workflow.rs:1762-1800): `-t`/`--list`
// reads an archive; extraction, creation, append, and update write, while
// `-O`/`--to-stdout` keeps the extraction on stdout.
function readOnlyTar(list) {
  let lists = false;
  for (let index = 1; index < list.length; index += 1) {
    const token = list[index];
    if (token.startsWith("--")) {
      const name = token.slice(2).split("=")[0];
      if (name === "list") lists = true;
      else if (
        ["file", "gzip", "bzip2", "xz", "zstd", "verbose", "to-stdout", "no-recursion", "absolute-names"].includes(name)
      ) {
        if (name === "file" && !token.includes("=")) index += 1;
      } else return false;
    } else if (token.startsWith("-")) {
      const flags = token.slice(1);
      if (flags.length === 0) return false;
      for (const flag of flags) {
        if (flag === "t") lists = true;
        else if (["f", "v", "z", "j", "J", "O"].includes(flag)) continue;
        else return false;
      }
    } else if (index === 1 && /^[a-zA-Z]+$/.test(token)) {
      // Old-style bundle before the first operand: `tar tf a.tar.gz` is a
      // listing, `tar xf a.tar` is not.
      for (const flag of token) {
        if (flag === "t") lists = true;
        else if (["f", "v", "z", "j", "J", "O"].includes(flag)) continue;
        else return false;
      }
    }
  }
  return lists;
}

function cargoIndex(list) {
  let index = 1;
  while (index < list.length) {
    const token = list[index];
    if (token.startsWith("+")) {
      index += 1;
    } else if (["--color", "--config", "-C", "--explain", "-Z"].includes(token)) {
      index += 2;
    } else if (
      token.startsWith("--color=") ||
      token.startsWith("--config=") ||
      token.startsWith("--explain=") ||
      (token.startsWith("-C") && token.length > 2) ||
      (token.startsWith("-Z") && token.length > 2) ||
      (token.startsWith("-") && token !== "--")
    ) {
      index += 1;
    } else {
      break;
    }
  }
  return index;
}

function readOnlyCargo(list) {
  const index = cargoIndex(list);
  return list[index] === "fmt" && checkFlag(list.slice(index + 1), true);
}

// Only cargo fmt can forward a check through the first -- separator.
const FORMAT_VALUES = new Set(["-p", "--package", "--manifest-path", "--message-format",
  "--config", "--config-path", "--edition", "--style-edition", "--emit", "--print"]);
const DIFF_VALUES = new Set(["--src-prefix", "--dst-prefix", "--line-prefix", "--diff-filter", "--output-indicator-new",
  "-S", "-G", "-O", "--find-object", "--anchored", "--diff-algorithm", "--rotate-to", "--skip-to"]);

function checkFlag(args, forward = false, values = FORMAT_VALUES) {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--check") return true;
    if (arg.startsWith("#")) break;
    if (arg === "--") {
      if (!forward) break;
      forward = false;
    } else if (values.has(arg)) i++;
  }
  return false;
}

function gitIndex(list) {
  let index = 1;
  while (index < list.length) {
    const token = list[index];
    if (token === "-C") index += 2;
    else if (token === "--no-pager") index += 1;
    else if (token === "--git-dir" || token === "--work-tree") {
      if (index + 1 >= list.length) return list.length;
      index += 2;
    } else if (token.startsWith("-C") && token.length > 2) index += 1;
    else if (token.startsWith("--git-dir=") || token.startsWith("--work-tree=")) index += 1;
    else break;
  }
  return index;
}

function readOnlyGit(list) {
  const index = gitIndex(list);
  const sub = list[index];
  if (!sub) return false;
  const args = list.slice(index + 1);
  if (args.some((token) => token.startsWith("--output"))) return false;
  if (
    ["status", "diff", "log", "show", "blame", "ls-files", "rev-parse", "rev-list", "merge-base"].includes(
      sub,
    )
  ) {
    return true;
  }
  if (sub === "remote") return args.length > 0 && args.every((t) => t === "-v" || t === "--verbose");
  if (sub === "branch") return args.length > 0 && args.every((t) => t === "--show-current");
  return false;
}

function readOnlySed(list) {
  let quiet = false;
  let sawE = false;
  const scripts = [];
  let afterDdash = false;
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (!afterDdash && token === "--") {
      afterDdash = true;
      continue;
    }
    if (!afterDdash && token.startsWith("--")) {
      if (
        token === "--in-place" ||
        token.startsWith("--in-place=") ||
        token === "--file" ||
        token.startsWith("--file=")
      ) {
        return false;
      }
      if (token === "--quiet" || token === "--silent") quiet = true;
      else if (token === "--expression") {
        sawE = true;
        if (i + 1 >= list.length) return false;
        scripts.push(list[i + 1]);
        i += 1;
      } else if (token.startsWith("--expression=")) {
        sawE = true;
        scripts.push(token.slice("--expression=".length));
      } else if (
        !["--regexp-extended", "--posix", "--sandbox", "--separate", "--zero-terminated"].includes(
          token,
        )
      ) {
        return false;
      }
      continue;
    }
    if (!afterDdash && token.startsWith("-") && token.length > 1) {
      const rest = token.slice(1);
      for (let j = 0; j < rest.length; j += 1) {
        const ch = rest[j];
        const tail = rest.slice(j + 1);
        if (ch === "n") quiet = true;
        else if (["E", "r", "u", "s", "z"].includes(ch)) continue;
        else if (ch === "e") {
          sawE = true;
          if (tail) scripts.push(tail);
          else {
            if (i + 1 >= list.length) return false;
            scripts.push(list[i + 1]);
            i += 1;
          }
          break;
        } else return false;
      }
      continue;
    }
    if (!sawE && scripts.length === 0) scripts.push(token);
  }
  return quiet && scripts.length > 0 && scripts.every((s) => safeSedScript(s));
}

function safeSedScript(script) {
  let i = 0;
  let sawCmd = false;
  while (i < script.length) {
    while (i < script.length && (/[\s;]/.test(script[i]))) i += 1;
    if (i >= script.length) break;
    const next1 = skipSedAddr(script, i);
    if (next1 < 0) return false;
    i = next1;
    while (i < script.length && /\s/.test(script[i])) i += 1;
    if (script[i] === ",") {
      i += 1;
      while (i < script.length && /\s/.test(script[i])) i += 1;
      const next2 = skipSedAddr(script, i);
      if (next2 < 0) return false;
      i = next2;
      while (i < script.length && /\s/.test(script[i])) i += 1;
    }
    if (script[i] !== "p") return false;
    i += 1;
    sawCmd = true;
    while (i < script.length && (script[i] === " " || script[i] === "\t")) i += 1;
    if (i < script.length && script[i] !== ";" && script[i] !== "\n") return false;
  }
  return sawCmd;
}

function skipSedAddr(script, start) {
  const first = script[start];
  if (!first) return -1;
  if (first === "$") return start + 1;
  if (/[0-9]/.test(first)) {
    let i = start + 1;
    while (i < script.length && /[0-9]/.test(script[i])) i += 1;
    return i;
  }
  if (first === "/") {
    let escaped = false;
    for (let i = start + 1; i < script.length; i += 1) {
      const ch = script[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        continue;
      }
      if (ch === "/") return i + 1;
    }
  }
  return -1;
}

const HELP_FLAGS = new Set(["-h", "--help", "-V", "--version", "--list", "--no-run", "--dry-run"]);
const REMINDER_CAP = 2;

export function scopeHeaderMap(sessionId, agentId) {
  const session = scopeToken(sessionId);
  if (!session) return {};
  // A supplied but illegal agent id must not create a session-only key.
  // Hooks and the worker request would otherwise land in different scopes.
  const agentText = String(agentId ?? "");
  if (agentText && !scopeToken(agentText)) return {};
  const headers = { "x-witness-session": session };
  if (agentText) headers["x-witness-agent"] = agentText;
  return headers;
}

function scopeToken(value) {
  const text = String(value ?? "");
  return SCOPE_TOKEN.test(text) ? text : "";
}

export function scopeHeadersFromAgent(agent) {
  if (!agent || typeof agent !== "object") return null;
  const sessionId = agent.session?.id || agent.id || "";
  const agentId = agent.id || "";
  const headers = scopeHeaderMap(sessionId, agentId);
  return Object.keys(headers).length ? headers : null;
}

function scopeFromWorker(ctx, request) {
  if (request?.purpose) return null;
  // Only the OpenCode Go route reaches the local witness-proxy. Stamping any
  // other provider would leak Jev scope headers to an unrelated upstream.
  if (request?.provider !== "opencode-go") return null;
  let sessionId = typeof request?.sessionId === "string" ? request.sessionId : "";
  let agentId = "";
  try {
    const agents = ctx?.agents;
    const initiator =
      agents && typeof agents.currentInitiator === "function" ? agents.currentInitiator() : undefined;
    if (initiator && typeof initiator === "object") {
      agentId = initiator.id || "";
      if (!sessionId) sessionId = initiator.session?.id || initiator.id || "";
    }
  } catch {
    // The registry is closing, or this call has no initiator. Leave it unscoped.
  }
  // Installed DSH requires agent.id === session.id. Copying the session id
  // keeps the worker key equal to the hook key when the initiator is absent.
  if (!agentId) agentId = sessionId;
  const headers = scopeHeaderMap(sessionId, agentId);
  return Object.keys(headers).length ? headers : null;
}

export function freshVerification() {
  return {
    requiresCheck: false,
    optOut: false,
    mutated: false,
    verification: "none",
    failedExit: null,
    failedCommand: "",
    remindedMissing: false,
    remindedFailure: "",
    reminders: 0,
    seenCheckIds: [],
    lastCheckSeq: null,
    lastFailedCheckSeq: null,
    hasUnremediatedTestFailure: false,
  };
}

export function checkIntent(text) {
  const raw = String(text || "");
  const optOut =
    /\b(do not|don't|dont|no need to)\s+(run|execute|rerun)\s+(the\s+)?(tests?|checks?|verification)\b/i.test(
      raw,
    ) ||
    /\bwithout\s+(running|a)\s+(tests?|checks?|verification)\b/i.test(raw) ||
    /\bno tests\b/i.test(raw);
  if (optOut) return { requires: false, optOut: true };
  const requires =
    /\b(cargo\s+(test|clippy|check)|npm\s+test|pnpm\s+test|yarn\s+test|node\s+--test|pytest|go\s+test|scripts\/check-local\.sh|node\s+verify\.mjs)\b/i.test(
      raw,
    ) ||
    /\b(run|execute|rerun)\s+(the\s+)?(tests?|checks?|verification)\b/i.test(raw) ||
    /\b(tests?|checks?)\s+must\s+pass\b/i.test(raw);
  return { requires, optOut: false };
}

export function noteUserInstruction(text) {
  const intent = checkIntent(text);
  return {
    ...freshVerification(),
    requiresCheck: intent.requires,
    optOut: intent.optOut,
  };
}

export function noteToolOutcome(state, note) {
  const next = { ...state };
  if (!Array.isArray(next.seenCheckIds)) next.seenCheckIds = [];
  const checkNote = isCheckTool(note?.name);
  if (checkNote) {
    const checkId = typeof note?.checkId === "string" && note.checkId ? note.checkId : "";
    if (checkId) {
      if (next.seenCheckIds.includes(checkId)) return next;
      next.seenCheckIds = [...next.seenCheckIds, checkId].slice(-512);
    }
  }
  const checkStatus = checkNote ? String(note?.checkStatus || "").toLowerCase() : "";
  const checkPreLaunch = checkNote &&
    isPreLaunchCheckStatus(checkStatus, note?.processSpawned, note?.cleanupIncomplete);
  const postSpawnUncertain = checkNote && (
    note?.cleanupIncomplete === true ||
    ((checkStatus === "cancelled" || checkStatus === "infrastructure_error") &&
      note?.processSpawned !== false)
  );
  let outcome = note?.mutation ?? mutationOutcome(note);
  if (postSpawnUncertain && outcome === "unchanged") outcome = "unknown";
  const kind = outcome === "unchanged" && isShell(note?.name)
    ? verificationKind(note.command || "", note.exitCode)
    : null;
  // changed and unknown both mean a prior pass is stale. Unknown covers a
  // partial/possibly mutating command that failed after it may have written.
  if (outcome !== "unchanged") {
    next.mutated = true;
    if (next.verification === "passed") {
      next.verification = "none";
      next.failedCommand = "";
      next.failedExit = null;
      next.remindedMissing = false;
    }
  }
  if (checkNote) {
    const status = checkStatus;
    const seq = typeof note?.checkSeq === "number" && Number.isFinite(note.checkSeq)
      ? note.checkSeq : null;
    const previousLastCheck = typeof next.lastCheckSeq === "number" ? next.lastCheckSeq : null;
    if (seq !== null) {
      next.lastCheckSeq = previousLastCheck === null ? seq : Math.max(previousLastCheck, seq);
    }
    const freshness = note?.freshness === undefined ? "fresh" : String(note.freshness);
    if (freshness !== "fresh") return next;
    const preLaunch = checkPreLaunch;
    const zeroTests = note?.zeroTests === true || status === "zero_tests";
    const checkVerifierKind = String(note?.verifierKind || "").toLowerCase();
    const checkIsTest = checkVerifierKind === "test";
    const failureSignal = ["failed", "signaled", "timeout"].includes(status) ||
      (typeof note?.exitCode === "number" && note.exitCode !== 0 && !preLaunch &&
        !zeroTests && status !== "unknown");
    const outOfOrder = seq !== null && (
      (previousLastCheck !== null && seq < previousLastCheck) ||
      (typeof next.lastFailedCheckSeq === "number" && seq < next.lastFailedCheckSeq));
    if (failureSignal) {
      if (seq !== null && !outOfOrder) {
        next.lastFailedCheckSeq = typeof next.lastFailedCheckSeq === "number"
          ? Math.max(next.lastFailedCheckSeq, seq) : seq;
      }
      if (!outOfOrder) {
        next.verification = "failed";
        next.failedExit = typeof note?.exitCode === "number" ? note.exitCode : null;
        const label = note?.command ||
          checkInvocationText(note?.checkProgram, note?.checkArgs);
        next.failedCommand = String(label || "").trim().slice(0, 180);
        if (checkIsTest) next.hasUnremediatedTestFailure = true;
      }
      return next;
    }
    const allowedScope = ["full", "compile_only", "format", "lint", "diff"]
      .includes(String(note?.checkScope || ""));
    const unresolvedFailedTest = next.hasUnremediatedTestFailure === true &&
      !checkIsTest;
    const clear = outcome === "unchanged" && status === "passed" &&
      note?.exitCode === 0 && !note?.signal && note?.proofEligible === true &&
      !zeroTests && allowedScope && !outOfOrder && note?.authorization === "allowed" &&
      !(seq !== null && typeof next.lastFailedCheckSeq === "number" &&
        seq < next.lastFailedCheckSeq) && !unresolvedFailedTest;
    if (clear) {
      next.verification = "passed";
      next.failedCommand = "";
      next.failedExit = null;
      next.remindedMissing = false;
      if (checkIsTest) next.hasUnremediatedTestFailure = false;
    }
    return next;
  }
  if (kind === "passed" || (outcome === "changed" && isShell(note.name) &&
      note.exitCode === 0 && !note.isError && mixedChecks(note.command || "")?.tail.length)) {
    next.verification = "passed";
    next.failedCommand = "";
    next.failedExit = null;
    return next;
  }
  if (kind === "failed") {
    next.verification = "failed";
    next.failedExit = note.exitCode;
    next.failedCommand = String(note.command || "").trim().slice(0, 180);
  }
  return next;
}

export function reminderForStop(state) {
  if (!state || state.reminders >= REMINDER_CAP) return null;
  // A fresh passing check needs no repeated run, regardless of prior edits.
  if (state.verification === "passed") return null;
  if (state.verification === "failed" && state.remindedFailure !== failureKey(state)) {
    const command = state.failedCommand || "the check";
    return {
      kind: "failed",
      text: `Verification failed (exit ${state.failedExit}) for \`${command}\`. This is a failed check, not a missing one. Do not stop on a red result. Fix the failure and rerun that check.`,
    };
  }
  if (state.optOut || !state.requiresCheck || !state.mutated ||
      state.verification !== "none" || state.remindedMissing) {
    return null;
  }
  const changed = state.mutated
    ? "Files changed and no requested check has run."
    : "The task asked for an executable check and none has run.";
  return {
    kind: "missing",
    text: `${changed} This is missing verification, not a failed check. Run the requested check before stopping. If this task does not need an executable test, say so in one sentence and stop.`,
  };
}

export function markReminded(state, kind) {
  const next = { ...state, reminders: state.reminders + 1 };
  if (kind === "failed") next.remindedFailure = failureKey(state);
  if (kind === "missing") next.remindedMissing = true;
  return next;
}

function failureKey(state) {
  return `${state.failedExit}:${state.failedCommand}`;
}

function takeReminder(verification, agent) {
  const state = verification.get(agent);
  const decision = reminderForStop(state);
  if (!decision) return "";
  verification.set(agent, markReminded(state, decision.kind));
  return decision.text;
}

function messageText(message) {
  const content = message?.content;
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((block) => (block?.type === "text" ? String(block.text || "") : ""))
    .join("\n");
}

// A shell observation whose exit status covers the whole command. Only an
// `&&` list qualifies. A pipe, `||`, `;`, newline, or background `&` does not.
// A failed check makes earlier positives stale even when a pipe or redirect
// hid the verifier's own exit status. A failed build/staging command, or a
// failed read-only inspection, is not evidence that source changed.
function failureInvalidates(command, failed) {
  if (!failed) return false;
  if (containsVerifier(command) || knownSourceWriter(command)) return true;
  if (readOnlyShell(command)) return false;
  const targets = shellWriteTargets(stripSinkRedirects(command)) || [];
  if (targets.some((target) => !temporaryOutput(target))) return true;
  if (nonWorkspaceCommand(command)) return false;
  // An unknown failed command may have written part of the workspace. Known
  // network/inspection commands are excluded by nonWorkspaceSegment so a
  // failed curl or status call does not erase unrelated proof.
  return true;
}

function containsVerifier(command) {
  const cleaned = stripSinkRedirects(command);
  const parts = andParts(cleaned);
  if (parts) return parts.some((part) => segmentVerifier(part, 0));
  for (const group of pipelineGroups(cleaned)) {
    for (const stage of splitStages(group)) {
      if (segmentVerifier(stripSinkRedirects(stage), 0)) return true;
    }
  }
  return false;
}

// Keep the write outcome for the proxy even when a later check passes.
function mixedChecks(command) {
  const parts = andParts(stripSinkRedirects(command));
  if (!parts || parts.length < 2 || hasShellSubstitution(command)) return null;
  let before = 0;
  let wrote = false;
  const tail = [];
  for (const raw of parts) {
    const part = stripOutputRedirects(raw).trim();
    if (!part || hasRedirect(part)) return null;
    // A shell exit or replacement can succeed without reaching the tail.
    if (["exit", "exec", "return"].includes(tokens(part)[0])) return null;
    const redirectWrite = unsafeOutputRedirect(raw);
    if (!redirectWrite && segmentVerifier(part, 0)) tail.push(part);
    else if (redirectWrite || hasRedirect(raw) || (!readOnlySegment(part) && !segmentReadOnly(part))) {
      wrote = true;
      before += tail.length;
      tail.length = 0;
    }
  }
  return wrote && (before || tail.length) ? { before, tail } : null;
}

export function verificationKind(command, exitCode) {
  if (typeof exitCode !== "number" || !Number.isInteger(exitCode)) return null;
  if (hasShellSubstitution(command)) return null;
  // A redirect to a source/workspace target is a write, not a pure check;
  // only diagnostics/log/temporary sinks may be stripped.
  if (unsafeOutputRedirect(command)) return null;
  // Output redirection (including `2>&1`, `>/dev/null`, and `> log`) does
  // not replace the command's exit status; pipes and `;`/`||` still do.
  const parts = andParts(stripSinkRedirects(command));
  if (!parts || parts.length === 0) return null;
  let saw = false;
  for (const rawPart of parts) {
    const part = stripOutputRedirects(rawPart);
    if (!part.trim() || hasRedirect(part)) return null;
    if (segmentVerifier(part, 0)) saw = true;
    else if (hasRedirect(rawPart) || !segmentReadOnly(part)) return null;
  }
  if (!saw) return null;
  return exitCode === 0 ? "passed" : "failed";
}

function stripOutputRedirects(command) {
  let out = "";
  const scanner = new QuoteScanner();
  let i = 0;
  while (i < command.length) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      let j = i;
      if (command[j] === "&" && command[j + 1] === ">") {
        j += 1;
      } else if (/[0-9]/.test(command[j]) && command[j + 1] === ">") {
        j += 1;
      }
      if (command[j] === ">") {
        // Consume `>`, `>>`, an fd duplication target (`&1`, `&-`), or the
        // destination word. Quoted destinations are skipped at quote depth.
        j += 1;
        if (command[j] === ">") j += 1;
        if (command[j] === "&") {
          j += 1;
          while (j < command.length && /[0-9-]/.test(command[j])) j += 1;
        } else {
          while (j < command.length && (command[j] === " " || command[j] === "\t")) j += 1;
          let quote = null;
          while (j < command.length) {
            const ch = command[j];
            if (quote) {
              if (ch === "\\" && quote === '"') j += 1;
              else if (ch === quote) quote = null;
              j += 1;
              continue;
            }
            if (ch === '"' || ch === "'") {
              quote = ch;
              j += 1;
              continue;
            }
            if (/\s/.test(ch) || ";|&()<>".includes(ch)) break;
            if (ch === "\\") j += 1;
            j += 1;
          }
        }
        out += " ";
        i = j;
        continue;
      }
    }
    out += command.slice(i, next);
    i = next;
  }
  return out;
}

function andParts(command) {
  const parts = [];
  let start = 0;
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      const pair = command.slice(i, i + 2);
      const ch = command[i];
      if (pair === "&&") {
        parts.push(command.slice(start, i));
        start = i + 2;
        i += 2;
        continue;
      }
      if (ch === "#" && (i === 0 || /\s/.test(command[i - 1]))) return null;
      if (pair === "||" || ch === "|" || ch === ";" || ch === "&" || ch === "\n" || ch === "\r") {
        return null;
      }
    }
    i = next;
  }
  parts.push(command.slice(start));
  return parts;
}

function hasRedirect(segment) {
  const scanner = new QuoteScanner();
  for (let i = 0; i < segment.length; ) {
    const { ctx, next } = scanner.step(segment, i);
    if (ctx === "plain" && (segment[i] === ">" || segment[i] === "<")) return true;
    i = next;
  }
  return false;
}

function segmentVerifier(segment, depth) {
  if (depth > 4) return false;
  const raw = tokens(segment);
  if (raw.some((token) => HELP_FLAGS.has(token))) return false;
  const payload = envSplitStringCommand(raw);
  if (payload !== null) {
    const nested = andParts(payload);
    if (!nested || nested.length !== 1) return false;
    return segmentVerifier(nested[0], depth + 1);
  }
  const list = unwrapCommandTokens(raw);
  const head = baseName(list[0] || "");
  if (head === "cargo") return cargoVerifier(list);
  if (head === "rustfmt") return checkFlag(list.slice(1));
  if (head === "git") {
    const i = gitIndex(list);
    return list[i] === "diff" && readOnlyGit(list) && checkFlag(list.slice(i + 1), false, DIFF_VALUES);
  }
  if (head === "nix") return nixVerifier(list, depth);
  if (head === "node") return nodeVerifier(list);
  if (head === "pytest" || head === "py.test") {
    return !list.some((token) => ["--collect-only", "--co", "--setup-plan", "--fixtures"].includes(token));
  }
  if (head === "check-local.sh") return true;
  if ((head === "npm" || head === "pnpm" || head === "yarn") &&
      (list[1] === "test" || (list[1] === "run" && ["test", "check"].includes(list[2])))) {
    return !list.some((token) => token === "--listTests" || token === "--list-tests");
  }
  if (head === "go" && list[1] === "test") {
    return !list.some((token) =>
      token === "-list" || token === "--list" ||
      token.startsWith("-list=") || token.startsWith("--list=") ||
      token.startsWith("-test.list=") || token.startsWith("--test.list="));
  }
  if (head === "make") return makeVerifier(list);
  if (head === "python" || head === "python3") {
    if (list[1] !== "-m") return false;
    const module = list[2];
    const rest = list.slice(3);
    if (["pytest", "unittest"].includes(module)) {
      return !rest.some((token) => ["--collect-only", "--co", "--setup-plan", "--fixtures"].includes(token));
    }
    if (module === "mypy") return true;
    if (module === "black") return rest.includes("--check") || rest.includes("--diff");
    if (module === "ruff") {
      if (rest.includes("--fix") || rest.includes("--fix-only")) return false;
      if (rest[0] === "format") return rest.includes("--check");
      return rest[0] === "check";
    }
    return false;
  }
  if (head === "ruff") {
    if (list.slice(1).includes("--fix") || list.slice(1).includes("--fix-only")) return false;
    return list[1] === "check" || (list[1] === "format" && list.includes("--check"));
  }
  if (head === "black") return list.includes("--check") || list.includes("--diff");
  if (head === "mypy") return true;
  return false;
}

const MAKE_DRY_RUN = new Set(["-n", "--dry-run", "--just-print", "--recon", "-q", "--question"]);
const MAKE_VALUED = new Set(["-C", "--directory", "-f", "--file", "-I", "--include-dir",
  "-o", "--old-file", "-W", "--what-if", "-j", "--jobs", "-l", "--load-average"]);

function makeVerifier(list) {
  if (list.slice(1).some((token) => MAKE_DRY_RUN.has(token))) return false;
  let i = 1;
  while (i < list.length) {
    const token = list[i];
    if (!token.startsWith("-")) break;
    if (MAKE_VALUED.has(token)) i += 2;
    else i += 1;
  }
  return list.slice(i).some((token) => token === "test" || token === "check") &&
    (list[i] === "test" || list[i] === "check");
}

function cargoVerifier(list) {
  const i = cargoIndex(list);
  const token = list[i];
  if (token === "fmt") return checkFlag(list.slice(i + 1), true);
  if (token === "nextest") return list[i + 1] === "run" && !list.includes("--no-run");
  return token === "test" || token === "clippy" || token === "check";
}

function nixVerifier(list, depth) {
  if (list[1] !== "develop") return false;
  let at = list.indexOf("--command");
  if (at < 0) at = list.indexOf("-c");
  if (at < 0 || at + 1 >= list.length) return false;
  return segmentVerifier(list.slice(at + 1).join(" "), depth + 1);
}

function nodeVerifier(list) {
  let saw = false;
  let i = 1;
  while (i < list.length) {
    const token = list[i];
    if (token === "--") return saw;
    if (token === "--test") {
      saw = true;
      i += 1;
      continue;
    }
    if (["-e", "--eval", "-p", "--print", "-v", "--version", "-h", "--help", "-c", "--check"].includes(token)) {
      return false;
    }
    if (token.startsWith("--eval=") || token.startsWith("--print=") || token.startsWith("--test=")) {
      return false;
    }
    if (
      [
        "-r",
        "--require",
        "--import",
        "-C",
        "--conditions",
        "--loader",
        "--experimental-loader",
        "--input-type",
        "--env-file",
        "--watch-path",
        "--title",
        "--test-reporter",
        "--test-reporter-destination",
        "--test-name-pattern",
        "--test-skip-pattern",
        "--test-timeout",
        "--test-concurrency",
      ].includes(token)
    ) {
      i += 2;
      continue;
    }
    if (token.startsWith("-") && token.length > 1) {
      i += 1;
      continue;
    }
    if (!saw && (token === "verify.mjs" || token.endsWith("/verify.mjs"))) {
      return list.slice(i + 1).every((item) => !HELP_FLAGS.has(item));
    }
    if (!saw) return false;
    i += 1;
  }
  return saw;
}

function segmentReadOnly(segment) {
  const raw = tokens(segment);
  const list = unwrapCommandTokens(raw);
  const head = baseName(list[0] || "");
  if (["true", "pwd", "ls", "echo"].includes(head)) return true;
  if (head === "printf") {
    return raw[0] === "printf" &&
      !hasRedirect(stripSinkRedirects(segment)) &&
      !hasShellSubstitution(segment) &&
      !printsSecretEnv(segment) &&
      !(raw[1] || "").startsWith("-v");
  }
  if (head === "node") {
    return !hasRedirect(stripSinkRedirects(segment)) &&
      !hasShellSubstitution(segment) &&
      nodeCheckSegment(raw);
  }
  return head === "git" && readOnlyGit(list) && ["status", "diff", "log", "show"].includes(list[gitIndex(list)]);
}

// Redact credential values, not whole lines. Ordinary security prose such
// as "add a password reset screen" is task text, not a secret.
export function redactDiagnostic(value) {
  let text = String(value || "");
  let redacted = false;
  const sub = (pattern, replacement) => {
    text = text.replace(pattern, (...args) => {
      redacted = true;
      return typeof replacement === "function" ? replacement(...args) : replacement;
    });
  };
  sub(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)/gi, "[redacted]");
  // Header values may contain spaces and semicolons, so a credential
  // header consumes the rest of the line. The optional quote covers JSON.
  sub(/\b(authorization|cookie)\b["']?(\s*[:=]\s*)[^\r\n]*/gi,
    (match, key, separator) => `${key}${separator}[redacted]`);
  sub(/\b(api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|passwd|secret|private[_-]?key|client[_-]?secret)\b["']?(\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\r\n]+)/gi,
    (match, key, separator) => `${key}${separator}[redacted]`);
  sub(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g, "Bearer [redacted]");
  sub(/\b(?:sk-|gh[pousr]_|github_pat_|AKIA|xox[baprs]-|glpat-)[A-Za-z0-9_-]{6,}/g, "[redacted]");
  sub(/\/\/[^/\s@]+@/g, "//[redacted]@");
  text = text.replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "").trim();
  return { text, redacted };
}

// Commands and paths contextualize an observation. Neither chat text nor
// an argument without an observed result is proof of completion.
function diagnosticText(text, bytes) {
  return clipUtf8(redactDiagnostic(text).text, bytes);
}

function evidenceText(text, bytes) {
  return clipExcerpt(redactDiagnostic(text).text, bytes);
}

export function wireEvidence(entries) {
  return serializeWireEvidence(entries, (value) => redactDiagnostic(value).text);
}

const READ_ONLY_WORKSPACE_TARGET_EN = "(?:any\\s+(?:files?|code|source)|the\\s+(?:workspace|repo(?:sitory)?|codebase|files?|source|project)|files?|anything)";
const READ_ONLY_WORKSPACE_TARGET_RU = "(?:(?:каких-либо|любых)\\s+)?(?:файл\\p{L}*|код\\p{L}*|репозитори\\p{L}*|проект\\p{L}*|рабоч\\p{L}*\\s+област\\p{L}*|исходник\\p{L}*)";
const READ_ONLY_NO_MODIFY_PATTERN =
  `\\b(?:without\\s+(?:modifying|editing|changing|writing)\\s+${READ_ONLY_WORKSPACE_TARGET_EN}|` +
  `(?:do\\s+not|don't)\\s+(?:modify|edit|change|write|fix)\\s+${READ_ONLY_WORKSPACE_TARGET_EN}|` +
  `read[\\s-]only)\\b|` +
  `(?<!\\p{L})(?:без\\s+(?:изменени\\p{L}*|прав\\p{L}*|редактировани\\p{L}*)\\s+${READ_ONLY_WORKSPACE_TARGET_RU}|` +
  `не\\s+(?:изменя\\p{L}*|меня\\p{L}*|редактиру\\p{L}*|правь\\p{L}*|исправля\\p{L}*)\\s+(?:ничег\\p{L}*|никак\\p{L}*\\s+файл\\p{L}*|${READ_ONLY_WORKSPACE_TARGET_RU}))`;
const READ_ONLY_NO_MODIFY_RE = new RegExp(READ_ONLY_NO_MODIFY_PATTERN, "iu");
const READ_ONLY_NO_MODIFY_CLAUSE_RE = new RegExp(READ_ONLY_NO_MODIFY_PATTERN, "giu");
const READ_ONLY_DIAGNOSTIC_VERB_RE = /\b(?:diagnose|investigate|inspect|reproduce|report|explain|identify|triage|analyze|analyse)\b|(?<!\p{L})(?:диагностир\p{L}*|проанализир\p{L}*|исследу\p{L}*|воспроизвед\p{L}*|объясни\p{L}*|определи\p{L}*|проверь\p{L}*)/iu;
const MUTATING_GOAL_VERB_RE = /\b(?:fix|repair|patch|edit|modify|update|implement|add|create|remove|delete|refactor|resolve|apply|rewrite|change|commit|migrate|upgrade|install|correct|replace|write|set|ensure|revert|adjust|restore|make\s+(?:it|them|tests?|builds?|checks?|ci|lint|everything|this)\s+pass)\b|(?<!\p{L})(?:исправ\p{L}*|почин\p{L}*|измени\p{L}*|отредактир\p{L}*|обнов\p{L}*|реализ\p{L}*|добав\p{L}*|удал\p{L}*|созда\p{L}*|перепиш\p{L}*|примен\p{L}*|перенес\p{L}*|устрани\p{L}*|поправ\p{L}*|замени\p{L}*|скорректиру\p{L}*|верни\p{L}*|восстанов\p{L}*|настро\p{L}*|сдела\p{L}*|перевед\p{L}*|откат\p{L}*|запиш\p{L}*|поменя\p{L}*)/iu;

export function enforceBodyByteCap(body, keepCount = 0, maxBytes = WIRE_LIMITS.maxBodyBytes) {
  if (!body || !Array.isArray(body.evidence)) return body;
  const fits = () => Buffer.byteLength(JSON.stringify(body)) <= maxBytes;
  if (fits()) return body;
  // Shadow metadata must never displace legacy evidence.
  for (const entry of body.evidence) {
    if (entry?.check) {
      delete entry.check.invocation;
      delete entry.check.test_outcome;
    }
  }
  if (fits()) return body;
  const shedFields = (start, end, fields) => {
    for (const field of fields) {
      for (let i = end - 1; i >= start; i -= 1) {
        if (fits()) return true;
        if (Object.prototype.hasOwnProperty.call(body.evidence[i] || {}, field)) {
          delete body.evidence[i][field];
        }
      }
    }
    return fits();
  };
  const keep = Math.max(0, Math.min(keepCount, body.evidence.length));
  if (shedFields(keep, body.evidence.length, ["changed_files", "excerpt", "output_tail"])) return body;
  while (body.evidence.length > keep && !fits()) body.evidence.pop();
  if (fits()) return body;
  if (shedFields(0, body.evidence.length, ["changed_files", "excerpt", "output_tail"])) return body;
  while (body.evidence.length > 0 && !fits()) body.evidence.shift();
  return body;
}

export function isReadOnlyDiagnosticGoal(task) {
  const goal = String(task?.goal || "");
  if (!goal.trim()) return false;
  const noModify = READ_ONLY_NO_MODIFY_RE.test(goal);
  const diagnostic = READ_ONLY_DIAGNOSTIC_VERB_RE.test(goal);
  if (!diagnostic) return false;
  if (!noModify && task?.classification !== "read_only") return false;
  const stripped = goal.replace(READ_ONLY_NO_MODIFY_CLAUSE_RE, " ");
  return !MUTATING_GOAL_VERB_RE.test(stripped);
}

function taskDiagnostics(registration) {
  const tasks = new WeakMap();
  const starts = new WeakMap();
  const off = new WeakSet();
  const skipRestore = new WeakSet();
  const unreadable = new WeakSet();
  const experimentalMode = (flags) => flags?.workflow_mode === "experimental-review" ||
    (flags?.workflow_mode === "advisory" && flags?.experimental_review === true);
  const enforceExplicitMode = (flags) => flags?.acceptance_mode === "enforce_explicit";
  const diagnosticsActive = (flags) => experimentalMode(flags)
    ? true
    : flags?.automatic_diagnostics === true && flags?.workflow_mode === "advisory";
  const isExpectedEnforce = () => registration.expectedAcceptanceMode === "enforce_explicit" || registration.expectRunContract === true;
  const isFailClosed = () => isExpectedEnforce() && registration.configFailed === true;
  const enabled = (flags) => diagnosticsActive(flags) || enforceExplicitMode(flags) || isExpectedEnforce();
  const key = (agent) => agent?.session || agent;
  const unavailable = { status: "unavailable", summary: "Jev diagnostic unavailable" };
  const scopeKeyOf = (headers) => `${headers?.["x-witness-session"] || ""}\0${headers?.["x-witness-agent"] || ""}`;
  const failClosedResult = (reason) => ({
    _server_enforced: true,
    enforced: true,
    status: "blocked",
    reason: reason || "enforce_config_unavailable",
    remaining: [],
    required_checks: [],
    continuations_used: 0,
    continuation_allowed: false,
  });

  const SNAPSHOT_EVENTS = new Set(["task_started", "check_started", "check_finished"]);
  const SNAPSHOT_EVENT_TIMEOUT_MS = 5000;
  const LIGHT_EVENT_TIMEOUT_MS = 1500;
  const EVALUATE_MAX_BYTES = 60 * 1024;
  const EVALUATE_KINDS = new Set([
    "required", "alternative", "sequence", "conditional", "prohibition", "verifiable_outcome",
  ]);

  function taskIdentity(task) {
    if (typeof task.pinnedTaskId === "string" && task.pinnedTaskId) {
      task.taskId = task.pinnedTaskId;
      return task.pinnedTaskId;
    }
    return task.taskId ||= createHash("sha256")
      .update(`${task.headers?.["x-witness-session"] || ""}\0${task.headers?.["x-witness-agent"] || ""}\0${task.goal || ""}\0${task.turn ?? ""}`)
      .digest("hex").slice(0, 16);
  }

  function ensureDeliveryState(task) {
    if (task.deliveryState) return task.deliveryState;
    const id = task.pinnedTaskId || task.taskId || null;
    const existing = id ? registration.deliveryByTask?.get(id) : null;
    const state = existing || {
      queue: Promise.resolve(task.delivery),
      failed: task.deliveryFailed === true,
      historyLostSent: task.historyLostSent === true,
    };
    task.deliveryState = state;
    if (id && task.pinnedTaskId) registration.deliveryByTask?.set(id, state);
    return state;
  }

  function emit(task, type, fields = {}) {
    if (!task || task.cancelled || !registration.controlToken) return;
    const event = { type, task_id: taskIdentity(task), event_id: randomUUID(), ...fields };
    const timeoutMs = SNAPSHOT_EVENTS.has(type) ? SNAPSHOT_EVENT_TIMEOUT_MS : LIGHT_EVENT_TIMEOUT_MS;
    const state = ensureDeliveryState(task);
    // Preserve host dispatch order across turns on the same pinned task,
    // including callbacks that DSH does not await.
    const next = Promise.resolve(state.queue).then(async () => {
      if (state.historyLostSent) return;
      if (state.failed) event.history_lost = true;
      const res = await postJsonResult(registration.base, "/witness/events", event, timeoutMs, task.headers);
      if (res.ok) {
        if (event.history_lost) {
          state.historyLostSent = true;
          task.historyLostSent = true;
        }
      } else if (
        type === "log_read" &&
        res.status === 409 &&
        String(res.error || "").includes("unknown check_id")
      ) {
        // Observation error for an unrecorded check_id must not trigger history_lost.
      } else {
        state.failed = true;
        task.deliveryFailed = true;
        if (isExpectedEnforce() || enforceExplicitMode(registration.config) || task.explicitBound === true) {
          recordBridgeFault(registration, type === "turn_started" ? "turn_start_unavailable" : "event_delivery_failed");
        }
        if (res.status === 507 && String(res.error || "").includes("ledger capacity exhausted")) {
          state.historyLostSent = true;
          task.historyLostSent = true;
        }
      }
    });
    state.queue = next;
    task.delivery = next;
    return next;
  }

  function boundedEvaluatePayload(task, source) {
    const payload = {
      task_id: taskIdentity(task),
      evaluation_source: source,
      goal: diagnosticText(task.goal || "", 8000) || "Task",
      requirements: [],
      requirement_specs: [],
    };
    const seenReq = new Set();
    for (const raw of Array.isArray(task.requirements) ? task.requirements : []) {
      if (payload.requirements.length >= 24) break;
      const text = diagnosticText(raw, 1600);
      if (!text || seenReq.has(text)) continue;
      seenReq.add(text);
      payload.requirements.push(text);
    }
    const seenSpec = new Set();
    const specs = normalizeRequirements(Array.isArray(task.requirementSpecs) ? task.requirementSpecs : []);
    for (const [idx, spec] of specs.entries()) {
      if (payload.requirement_specs.length >= 24) break;
      const text = diagnosticText(spec?.text || "", 1600);
      if (!text) continue;
      const id = diagnosticText(spec?.id || `r${idx + 1}`, 128) || `r${idx + 1}`;
      if (seenSpec.has(id)) continue;
      seenSpec.add(id);
      const kind = EVALUATE_KINDS.has(spec?.kind) ? spec.kind : "required";
      const condition = diagnosticText(spec?.condition || "", 1600);
      const members = (Array.isArray(spec?.members) ? spec.members : [])
        .slice(0, 24)
        .map((m) => diagnosticText(m, 1600))
        .filter(Boolean);
      payload.requirement_specs.push({
        id,
        kind,
        text,
        ...(members.length ? { members } : {}),
        ...(condition ? { condition } : {}),
      });
    }
    const fits = () => Buffer.byteLength(JSON.stringify(payload), "utf8") <= EVALUATE_MAX_BYTES;
    while (!fits() && payload.requirement_specs.length > 0) {
      const last = payload.requirement_specs[payload.requirement_specs.length - 1];
      if (last.members?.length) last.members.pop();
      else if (last.condition) delete last.condition;
      else payload.requirement_specs.pop();
    }
    while (!fits() && payload.requirements.length > 0) payload.requirements.pop();
    if (!fits()) payload.goal = clipUtf8(payload.goal, 2000) || "Task";
    return payload;
  }

  async function evaluate(task, source) {
    if (!registration.controlToken || task.cancelled) return;
    await task.delivery;
    await postJson(registration.base, "/witness/evaluate", boundedEvaluatePayload(task, source), 3000, task.headers);
  }

  function sessionMetadata() {
    const base = registration.metadata || {};
    const flags = registration.config || {};
    const experimental = experimentalMode(flags);
    const meta = {
      ...base,
      workflow_mode: experimental ? "experimental-review"
        : typeof flags.workflow_mode === "string" ? flags.workflow_mode : "off",
      automatic_diagnostics: flags.automatic_diagnostics === true,
      experimental_review: experimental,
    };
    if (typeof flags.mode === "string") meta.mode = flags.mode;
    if (experimental) meta.mode = "experimental-review";
    if (typeof flags.proxy_version === "string") meta.proxy_version = flags.proxy_version;
    if (typeof flags.proxy_revision === "string") meta.proxy_revision = flags.proxy_revision;
    return meta;
  }

  function selectDiagnosticExtras(task, wireSelected, kind, experimental) {
    if (!["acceptance", "review"].includes(kind) || wireSelected.length === 0) {
      return [];
    }
    const preEditChecks = experimental ? (task.evidence || [])
      .filter((entry) => entry && entry.tool === "run_check" &&
        (entry.status === "stale" || entry.phase === "pre_edit"))
      .slice(-4)
      .map((entry) => ({
        ...entry,
        status: "stale",
        phase: "pre_edit",
        ok: false,
        check: entry.check && typeof entry.check === "object"
          ? { ...entry.check, freshness: "stale" }
          : entry.check,
      })) : [];
    const changes = experimental ? (task.changeSummaries || []).slice(-4) : [];
    const logReads = (task.logReads || []).slice(-4);
    const wiredCandidates = wireEvidence([...changes, ...logReads, ...preEditChecks]);
    const extras = [];
    let remainingSlots = Math.max(0, WIRE_LIMITS.maxItems - wireSelected.length);
    let remainingBytes = Math.max(
      0,
      WIRE_LIMITS.totalTextBytes - wireSelected.reduce((sum, e) => sum + Buffer.byteLength(String(e?.text || "")), 0),
    );
    for (const candidate of wiredCandidates) {
      if (remainingSlots <= 0) break;
      const bytes = Buffer.byteLength(String(candidate?.text || ""));
      if (bytes > remainingBytes) continue;
      extras.push(candidate);
      remainingSlots -= 1;
      remainingBytes -= bytes;
    }
    return extras;
  }

  function staleLogReads(task) {
    if (!Array.isArray(task.logReads) || !task.logReads.length) return;
    for (const entry of task.logReads) {
      if (!entry || entry.status === "stale") continue;
      entry.status = "stale";
      entry.phase = "pre_edit";
      entry.ok = false;
      if (entry.check && typeof entry.check === "object") {
        entry.check = { ...entry.check, freshness: "stale" };
      }
    }
  }

  function recordEditSummary(task, exec, args, result) {
    const name = String(exec?.name || "").toLowerCase();
    if (!EDIT_TOOLS.has(name) || result?.isError === true) return;
    const rawFiles = fsOperands(exec);
    const seen = new Set();
    const files = [];
    for (const item of rawFiles) {
      if (files.length >= WIRE_LIMITS.changedFiles) break;
      const clean = clipUtf8(redactDiagnostic(String(item || "")).text, WIRE_LIMITS.pathBytes);
      if (!clean || seen.has(clean)) continue;
      seen.add(clean);
      files.push(clean);
    }
    let rawDetail = "";
    if (typeof args?.old_string === "string" || typeof args?.new_string === "string") {
      const oldPart = typeof args.old_string === "string" ? `- ${args.old_string}` : "";
      const newPart = typeof args.new_string === "string" ? `+ ${args.new_string}` : "";
      rawDetail = [oldPart, newPart].filter(Boolean).join("\n");
    } else if (typeof args?.patch === "string" || typeof args?.input === "string") {
      rawDetail = String(args.patch || args.input || "");
    } else if (typeof args?.new_source === "string") {
      rawDetail = args.new_source;
    } else if (typeof args?.content === "string") {
      rawDetail = args.content;
    } else {
      rawDetail = resultText(result);
    }
    const excerpt = rawDetail
      ? clipExcerpt(redactDiagnostic(rawDetail).text, WIRE_LIMITS.excerptBytes)
      : "";
    const label = files.length ? files.join(", ") : name;
    const header = `changed ${label} [mutation non_proof]`;
    const text = diagnosticText(excerpt ? `${header}\n${excerpt}` : header, 1550);
    task.changeSeq = (task.changeSeq || 0) + 1;
    task.changeSummaries = Array.isArray(task.changeSummaries) ? task.changeSummaries : [];
    task.changeSummaries.push({
      id: `c${task.revision}-${task.changeSeq}`,
      tool: name,
      text,
      ok: false,
      status: "unverified",
      reason: "workspace_change",
      revision: String(task.revision),
      phase: "current",
      scope: { kind: "workspace_change", resource: "workspace", path: files[0] || "" },
      ...(files.length ? { changed_files: files } : {}),
      ...(excerpt ? { excerpt } : {}),
      check: { proof_eligible: false },
    });
    if (task.changeSummaries.length > 16) {
      task.changeSummaries.shift();
    }
  }

  function recordCheckLogRead(task, exec, result) {
    const args = argsOf(exec);
    const value = result?.value && typeof result.value === "object" ? result.value : null;
    const checkId = clipUtf8(
      redactDiagnostic(String(value?.check_id || args.check_id || "")).text,
      WIRE_LIMITS.checkIdBytes,
    );
    const logStatus = typeof value?.log_status === "string"
      ? clipUtf8(redactDiagnostic(value.log_status).text, WIRE_LIMITS.checkTokenBytes)
      : "";
    const query = [];
    if (typeof args.search === "string" && args.search.trim()) {
      query.push(`search=${JSON.stringify(clipUtf8(redactDiagnostic(args.search).text, 160))}`);
    }
    if (Number.isFinite(args.offset_bytes)) {
      query.push(`offset_bytes=${Math.trunc(args.offset_bytes)}`);
    } else if (Number.isFinite(value?.offset_bytes)) {
      query.push(`offset_bytes=${Math.trunc(value.offset_bytes)}`);
    }
    if (args.from_end === true) query.push("from_end=true");
    if (Number.isFinite(args.max_bytes)) query.push(`max_bytes=${Math.trunc(args.max_bytes)}`);
    const rawContent = typeof value?.content === "string" ? value.content : resultText(result);
    const excerpt = rawContent
      ? clipExcerpt(redactDiagnostic(rawContent).text, WIRE_LIMITS.excerptBytes)
      : "";
    const header = [
      "read_check_log",
      checkId ? `check_id=${checkId}` : "",
      query.length ? `[${query.join(" ")}]` : "",
      logStatus ? `log_status=${logStatus}` : "",
      "[inspection non_proof]",
    ].filter(Boolean).join(" ");
    const text = diagnosticText(excerpt ? `${header}\n${excerpt}` : header, 1550);
    const check = { proof_eligible: false };
    if (checkId) check.check_id = checkId;
    if (logStatus) check.log_status = logStatus;
    task.logReadSeq = (task.logReadSeq || 0) + 1;
    task.logReads = Array.isArray(task.logReads) ? task.logReads : [];
    const entry = normalizeEvidence({
      id: `l${task.revision}-${task.logReadSeq}`,
      tool: "read_check_log",
      text,
      ok: false,
      status: "unverified",
      reason: "check_log_read",
      revision: String(task.revision),
      phase: "current",
      scope: { kind: "check_log_read", resource: "check_log", target: checkId },
      ...(excerpt ? { excerpt } : {}),
      check,
    }, 0, Date.now());
    if (!entry) return;
    if (
      checkId &&
      !result?.isError &&
      (logStatus === "complete" || logStatus === "truncated")
    ) {
      emit(task, "log_read", { check_id: checkId, log_status: logStatus, excerpt, matched: true });
    }
    task.logReads.push(entry);
    if (task.logReads.length > 16) task.logReads.shift();
  }

  function normalizeStatus(status) {
    switch (status) {
      case "pass": return "verified";
      case "incomplete":
      case "missing":
      case "uncertain": return "unverified";
      case "defect": return "failed";
      default: return status;
    }
  }

  function normalizeResponse(response, kind) {
    const status = normalizeStatus(response?.status) || "unavailable";
    const items = Array.isArray(response?.items)
      ? response.items.map((item) => ({ ...item, status: normalizeStatus(item?.status) }))
      : [];
    return {
      ...response,
      status,
      items,
      diagnostic_id: response?.diagnostic_id,
      kind,
    };
  }

  function trace(task, event, details = {}) {
    const kind = details.kind || "";
    const trigger = details.trigger || "";
    const reason = details.reason || "";
    const payload = {
      diagnostic_id: String(details.diagnosticId || task.lastDiagnosticId || "system"),
      event,
      kind,
      trigger,
      reason: String(reason).slice(0, 512),
      detail: diagnosticText(details.detail || "", 500),
      metadata: sessionMetadata(),
    };
    task.lifecycle = task.lifecycle || [];
    task.lifecycle.push({ event, diagnostic_id: payload.diagnostic_id, kind, trigger, reason, ts: Date.now() });
    if (task.lifecycle.length > 64) task.lifecycle.shift();
    // The proxy trace log is available in real sessions, where the launcher
    // configures diagnostic persistence. Keeping it off otherwise avoids
    // extra network calls in hosts that only use hook endpoints.
    if (!process.env.DSH_WITNESS_DIAGNOSTIC_DIR || !registration.base || !task.headers) return;
    const pending = task.pendingTraces ??= new Set();
    const request = postJson(registration.base, "/witness/diagnostic-event", payload, 1000, task.headers);
    pending.add(request);
    request.then(() => pending.delete(request), () => pending.delete(request));
  }

  function funnelCounters(task) {
    return task.funnel ??= {
      tool_results: 0, eligible: 0, recorded: 0, dropped_aborted: 0,
      invalidated_stale: 0, evicted_budget: 0,
      dropped_masked_exit: 0, dropped_before_write: 0, additional_checks: 0,
    };
  }

  function acceptanceSnapshot(task, selected) {
    const counters = funnelCounters(task);
    const current = task.evidence.filter(e => e.status !== "stale").length;
    return {
      ...counters, current, selected,
      dropped_non_proof: counters.tool_results + counters.additional_checks - counters.dropped_aborted
        - counters.dropped_masked_exit - counters.dropped_before_write - counters.recorded,
      evicted_budget: counters.evicted_budget + current - selected,
    };
  }

  function nextDiagnosticId(task) {
    task.diagnosticSeq = (task.diagnosticSeq || 0) + 1;
    if (!task.diagnosticBase) {
      const scope = `${task.headers?.["x-witness-session"] || "s"}:${task.headers?.["x-witness-agent"] || "a"}`;
      task.diagnosticBase = createHash("sha256")
        .update(`${scope}:${process.pid}:${Date.now()}:${randomUUID()}`)
        .digest("hex").slice(0, 12);
    }
    return `diag-${task.diagnosticBase}-${task.diagnosticSeq}`;
  }

  function clearNotice(task, reason) {
    if (task.notice) {
      trace(task, "notice_cancelled", {
        diagnosticId: task.noticeMeta?.diagnosticId,
        kind: task.noticeMeta?.kind,
        reason,
      });
    }
    task.notice = null;
    task.noticeMeta = null;
  }

  function setNotice(task, text, meta = {}) {
    if (task.notice && (task.notice !== text ||
        task.noticeMeta?.diagnosticId !== meta.diagnosticId ||
        task.noticeMeta?.kind !== meta.kind ||
        task.noticeMeta?.reason !== meta.reason)) {
      trace(task, "notice_overwritten", {
        diagnosticId: task.noticeMeta?.diagnosticId,
        kind: task.noticeMeta?.kind,
        reason: `replaced_by:${meta.kind || "notice"}`,
      });
    }
    task.notice = text;
    task.noticeMeta = meta;
    trace(task, "notice_set", {
      diagnosticId: meta.diagnosticId,
      kind: meta.kind,
      reason: meta.reason || "",
      detail: text,
    });
  }

  function checkpoint(task) {
    if (task.cancelled || !process.env.DSH_WITNESS_DIAGNOSTIC_DIR) return;
    task.progress = task.detect.snapshot();
    task.pendingWriter = task.unknownWriter || Array.from(task.jobs.values()).some(job => job.mayWrite);
    task.saveFailed = !saveDiagnostic(task);
  }

  // A checkpoint is local history. Unobserved writes during downtime make
  // its evidence and verdict ineligible for a new acceptance decision.
  function current(agent) {
    const active = tasks.get(key(agent));
    if (active || skipRestore.has(key(agent)) || !enabled(registration.config) || !agent || off.has(key(agent)) ||
        agent.session?.header?.delegationDepth > 0) return active;
    const headers = scopeHeadersFromAgent(agent);
    if (!headers) return;
    if (!process.env.DSH_WITNESS_DIAGNOSTIC_DIR || unreadable.has(key(agent))) return;
    const saved = readDiagnostic(headers);
    if (saved === undefined) {
      // The checkpoint may contain an opt-out. Require explicit permission
      // before sending a goal, even if the storage recovers on its own.
      unreadable.add(key(agent));
      return;
    }
    if (saved?.off) {
      off.add(key(agent));
      return;
    }
    if (!saved) return;
    if (registration.controlToken) headers["x-witness-control-token"] = registration.controlToken;
    const writers = Array.isArray(saved.pendingWriters) ? saved.pendingWriters : [];
    if (saved.funnel && saved.currentCount) {
      saved.funnel.resumed_untracked = (saved.funnel.resumed_untracked || 0) + saved.currentCount;
    }
    const runMismatch = Boolean(
      saved.pinnedTaskId &&
      (saved.runId || registration.runId) &&
      saved.runId !== registration.runId,
    );
    const task = {
      ...saved, headers, restored: true, runMismatch, ready: Promise.resolve(),
      ...(runMismatch
        ? { pinnedTaskId: undefined, runId: undefined, explicitBound: false, taskId: undefined }
        : (typeof saved.pinnedTaskId === "string" && saved.pinnedTaskId
          ? { pinnedTaskId: saved.pinnedTaskId, taskId: saved.pinnedTaskId } : {})),
      requirementSpecs: Array.isArray(saved.requirementSpecs) && saved.requirementSpecs.length
        ? normalizeRequirements(saved.requirementSpecs) : normalizeRequirements(saved.requirements || []),
      evidenceArchive: [],
      continuations: runMismatch ? 0 : (Number.isSafeInteger(saved.continuations) ? Math.min(saved.continuations, 1) : 0),
      verdictCache: new Map(),
      limitation: typeof saved.limitation === "string" && saved.limitation ? saved.limitation : null,
      reviewedPlanRaw: null, reviewedPlanSignature: null, extractedPlan: "",
      jobs: new Map(writers.map((id) => [id, { inherited: true, mayWrite: true }])),
      detect: createProgressDetector(saved.progress, saved.sourceRevision),
      unknownWriter: saved.untrackedWriter === true || (saved.pendingWriter === true && writers.length === 0),
      untrackedWriter: saved.untrackedWriter === true,
      historicalOutcome: saved.outcome, outcome: null,
    };
    if (!runMismatch && task.pinnedTaskId) {
      registration.pinnedByScope?.set(scopeKeyOf(headers), {
        taskId: task.pinnedTaskId,
        runId: task.runId || null,
      });
    }
    tasks.set(key(agent), task);
    return task;
  }

  async function ask(task, kind, context = "", items = [], trigger = "", skipServerAccept = false) {
    if (task.cancelled || !enabled(registration.config)) {
      const id = nextDiagnosticId(task);
      task.lastDiagnosticId = id;
      trace(task, "request_cancelled", {
        diagnosticId: id, kind, trigger,
        reason: task.cancelled ? "task_cancelled" : "diagnostics_disabled",
      });
      return { ...unavailable, diagnostic_id: id };
    }
    const id = nextDiagnosticId(task);
    task.lastDiagnosticId = id;
    trace(task, "trigger", {
      diagnosticId: id, kind, trigger: trigger || task.phase || "diagnostic",
      reason: task.phase || "",
    });
    const experimental = experimentalMode(registration.config);
    const selected = kind === "triage" || kind === "plan_review" ? [] :
      kind === "course_check" ? task.trace :
      experimental ? selectAddressableEvidence(task, items, kind) : selectEvidence(task, items, kind);
    const wireSelected = wireEvidence(selected);
    const wireExtras = selectDiagnosticExtras(task, wireSelected, kind, experimental);
    const wireEntries = wireExtras.length ? [...wireSelected, ...wireExtras] : wireSelected;
    const cachePayload = {
      kind, goal: task.goal, partial_goal: task.partial,
      requirements: task.requirements, plan: task.plan,
      context: diagnosticText(context, 4000), items,
      evidence: selected,
      ...(wireExtras.length ? { extra_evidence: wireExtras } : {}),
      ...(experimental ? {
        experimental_review: true,
        requirement_specs: normalizeRequirements(items.length ? items :
          task.requirementSpecs?.length ? task.requirementSpecs : task.requirements),
      } : {}),
    };
    trace(task, "request", {
      diagnosticId: id, kind, trigger,
      reason: `evidence=${selected.length}`,
    });
    const metaObj = sessionMetadata();
    if (task.taskId || task.goal) {
      metaObj.task_id = taskIdentity(task);
    }
    const body = {
      kind, goal: task.goal, partial_goal: task.partial,
      requirements: task.requirements, plan: task.plan,
      evidence: wireEntries,
      context: diagnosticText(context, 4000), items,
      diagnostic_id: id,
      metadata: metaObj,
    };
    if (experimental) {
      body.experimental_review = true;
      const specs = normalizeRequirements(items.length ? items :
        task.requirementSpecs?.length ? task.requirementSpecs : task.requirements);
      if (specs.length) body.requirement_specs = specs;
    }
    enforceBodyByteCap(body, wireSelected.length);
    if (kind === "acceptance" && !skipServerAccept) {
      if (isFailClosed() || task.bindFailed) {
        const failRes = failClosedResult(task.bindError || registration.failClosedReason);
        task.lastDiagnosticId = id;
        return { ...failRes, diagnostic_id: id };
      }
      const consumeContinuation = trigger === "turn_stopping";
      if (enforceExplicitMode(registration.config) || task.explicitBound) {
        if (consumeContinuation) await emit(task, "report_submitted", { report_text: body.context });
        const accepted = await requestServerAccept(task, body.context, consumeContinuation);
        if (accepted._server_enforced) {
          task.lastDiagnosticId = id;
          return { ...accepted, diagnostic_id: id };
        }
        if (task.explicitBound) {
          const failRes = failClosedResult("explicit_contract_missing");
          task.lastDiagnosticId = id;
          return { ...failRes, diagnostic_id: id };
        }
        if (!consumeContinuation && accepted.enforced === false) {
          await emit(task, "report_submitted", { report_text: body.context });
        }
      } else {
        await emit(task, "report_submitted", { report_text: body.context });
      }
    }
    const snapshot = kind === "acceptance" ? acceptanceSnapshot(task, selected.length) : null;
    function reportFunnel(verdict) {
      if (!snapshot) return;
      const selectedIds = new Set(selected.map(e => e.id));
      const cited = new Set(verdict.items.flatMap(item => item.evidence || []).filter(cid => selectedIds.has(cid)));
      trace(task, "evidence_funnel", {
        diagnosticId: id, kind, trigger,
        detail: JSON.stringify({ ...snapshot, cited: cited.size }),
      });
    }
    if (experimental && ["acceptance", "review", "fact_check"].includes(kind)) {
      const local = precheckDiagnostic(task, kind, cachePayload);
      if (local) {
        const verdict = normalizeResponse({ ...local, diagnostic_id: id }, kind);
        reportFunnel(verdict);
        verdict.diagnostic_id = id;
        task.lastDiagnosticId = id;
        if (kind === "acceptance") {
          await evaluate(task, verdict.cache_hit ? "turn_stop" : "local_precheck");
          trace(task, "local_acceptance", { diagnosticId: id, kind, trigger, reason: verdict.status });
        }
        trace(task, "precheck", {
          diagnosticId: id, kind, trigger,
          reason: verdict.cache_hit ? "cache_hit" : (verdict.reason || "local_deterministic"),
        });
        trace(task, "verdict", {
          diagnosticId: id, kind, trigger, reason: verdict.status,
          detail: verdict.summary || "",
        });
        return verdict;
      }
    }
    const response = await postJson(registration.base, "/witness/diagnose", body, MODEL_TIMEOUT_MS, task.headers);
    if (!response && kind === "acceptance") await evaluate(task, "fallback");
    const raw = response?.status ? response : { ...unavailable, diagnostic_id: id };
    const verdict = normalizeResponse(raw, kind);
    reportFunnel(verdict);
    if (!verdict.diagnostic_id) verdict.diagnostic_id = id;
    task.lastDiagnosticId = verdict.diagnostic_id;
    if (experimental && ["acceptance", "review", "fact_check"].includes(kind) &&
        verdict.status !== "unavailable") {
      rememberVerdict(task, kind, cachePayload, verdict);
    }
    trace(task, "verdict", {
      diagnosticId: verdict.diagnostic_id, kind, trigger, reason: verdict.status,
      detail: verdict.summary || "",
    });
    return verdict;
  }

  async function reviewPlan(task, plan) {
    const experimental = experimentalMode(registration.config);
    if (experimental && planSignature(task.reviewedPlanRaw || "") === planSignature(plan) && task.planStatus) return;
    task.plan = plan;
    task.phase = "plan_review";
    checkpoint(task);
    const verdict = await ask(task, "plan_review", "", [], "plan");
    if (task.plan !== plan || task.cancelled) return;
    // A newer worker plan observed while this review was in flight makes the
    // verdict stale; the chained review for the newest plan owns the notice.
    if (task.workerPlan && planSignature(task.workerPlan) !== planSignature(plan)) return;
    task.phase = "monitor";
    task.planStatus = verdict.status;
    task.reviewedPlanRaw = plan;
    task.reviewedPlanSignature = planSignature(plan);
    checkpoint(task);
    if (["unverified", "failed"].includes(verdict.status) && !task.partial && !task.cancelled) {
      setNotice(task, "Plan review: " + diagnosticText(verdict.summary, 1000), {
        diagnosticId: verdict.diagnostic_id, kind: "plan_review", reason: verdict.status,
      });
    }
  }

  function formatEnforcedAccept(res, continuing = false) {
    const status = res.status || "unavailable";
    const contract = res.contract_id ? ` (${res.contract_id}@r${res.contract_revision ?? "?"})` : "";
    const counts = res.blocking ? ` blocking ${res.blocking.satisfied}/${res.blocking.total}` : "";
    const rem = (res.remaining || []).slice(0, 6).map(r => `${r.id} (${r.reason})`);
    const checks = (res.required_checks || []).slice(0, 6).map(c => {
      const parts = [
        `kind=${c.verifier_kind}`,
        `scope=${c.required_scope || "expected_fail"}`,
        `phase=${c.phase}`,
      ];
      if (c.require_non_zero_tests === true) parts.push("non_zero_tests=true");
      if (Array.isArray(c.expected_exit_codes) && c.expected_exit_codes.length) {
        parts.push(`exit=[${c.expected_exit_codes.join(",")}]`);
      }
      const m = c.matcher;
      if (m && typeof m === "object") {
        if (m.spec_id) parts.push(`spec=${m.spec_id}`);
        if (m.runner) parts.push(`runner=${m.runner}`);
        if (m.subcommand) parts.push(`sub=${m.subcommand}`);
        if (m.package) parts.push(`pkg=${m.package}`);
        if (m.target_kind) parts.push(`target_kind=${m.target_kind}`);
        if (m.target) parts.push(`target=${m.target}`);
        if (m.cwd_rel) parts.push(`cwd=${m.cwd_rel}`);
        if (Array.isArray(m.required_args) && m.required_args.length) {
          parts.push(`args=[${m.required_args.slice(0, 6).join(" ")}]`);
        }
      }
      return `run_check ${c.goal_id}: ${parts.join(" ")}`;
    });
    const head = continuing
      ? `[witness] Review attempt ${res.continuations_used || 1} of 1: acceptance ${status}${contract}${counts}.`
      : `[witness] Acceptance ${status}${contract}${counts}.`;
    const parts = [head];
    if (res.reason) parts.push(`Reason: ${res.reason}`);
    if (rem.length) parts.push(`Remaining: ${rem.join(", ")}`);
    if (checks.length) parts.push(`Required checks: ${checks.join("; ")}`);
    if (continuing) parts.push("Address the remaining items using run_check, or report the concrete blocker and stop.");
    return clipUtf8(parts.join("\n"), 2000);
  }

  async function requestServerAccept(task, reportText, consumeContinuation = true) {
    const state = ensureDeliveryState(task);
    await state.queue;
    const historyLost = (state.failed === true || task.deliveryFailed === true) &&
      !(state.historyLostSent === true || task.historyLostSent === true);
    const payload = {
      task_id: taskIdentity(task),
      report_text: diagnosticText(reportText || "", 16000),
      goal: diagnosticText(task.goal || "", 4000),
      requirements: (task.requirements || []).slice(0, 24).map(r => diagnosticText(r, 1600)).filter(Boolean),
      ...(historyLost ? { history_lost: true } : {}),
      ...(consumeContinuation ? {} : { consume_continuation: false }),
    };
    const ACCEPT_MAX_BYTES = 60 * 1024;
    const fits = () => Buffer.byteLength(JSON.stringify(payload), "utf8") <= ACCEPT_MAX_BYTES;
    while (!fits() && payload.requirements.length > 0) payload.requirements.pop();
    if (!fits()) payload.goal = clipUtf8(payload.goal, 2000);
    if (!fits()) payload.report_text = clipUtf8(payload.report_text, 4000);
    if (!fits()) {
      payload.goal = "";
      payload.report_text = "";
    }
    const res = await postJsonResult(registration.base, "/witness/accept", payload, MODEL_TIMEOUT_MS, task.headers);
    if (!res.ok) {
      if (isExpectedEnforce() || enforceExplicitMode(registration.config) || task.explicitBound === true) {
        if (res.status !== 409 || historyLost) {
          recordBridgeFault(registration, historyLost ? "event_history_lost" : "accept_unavailable");
        }
      }
      return {
        _server_enforced: true, enforced: true,
        status: res.status === 409 ? "conflict" : "unavailable",
        reason: historyLost ? "event_history_lost"
          : res.status === 409 ? "state_changed_during_review" : "accept_unavailable",
        remaining: [], required_checks: [], continuations_used: 0, continuation_allowed: false,
      };
    }
    if (res.data?.enforced === true) {
      if (historyLost) {
        return {
          _server_enforced: true, enforced: true,
          status: res.data.status === "accepted" ? "incomplete" : (res.data.status || "incomplete"),
          reason: "event_history_lost",
          contract_id: res.data.contract_id,
          contract_revision: res.data.contract_revision,
          blocking: res.data.blocking,
          remaining: res.data.remaining || [],
          required_checks: res.data.required_checks || [],
          continuations_used: res.data.continuations_used || 0,
          continuation_allowed: false,
        };
      }
      return { _server_enforced: true, ...res.data };
    }
    if (res.data?.enforced === false) {
      if (historyLost) {
        if (isExpectedEnforce() || enforceExplicitMode(registration.config) || task.explicitBound === true) {
          recordBridgeFault(registration, "event_history_lost");
        }
        return {
          _server_enforced: true, enforced: true,
          status: "unavailable",
          reason: "event_history_lost",
          remaining: [], required_checks: [], continuations_used: 0, continuation_allowed: false,
        };
      }
      return { _server_enforced: false, enforced: false };
    }
    if (isExpectedEnforce() || enforceExplicitMode(registration.config) || task.explicitBound === true) {
      recordBridgeFault(registration, "invalid_accept_response");
    }
    return {
      _server_enforced: true, enforced: true,
      status: "unavailable",
      reason: "invalid_accept_response",
      remaining: [], required_checks: [], continuations_used: 0, continuation_allowed: false,
    };
  }

  function handleEnforcedAccept(task, agent, res) {
    if (res.continuation_allowed === true && typeof agent.steer === "function") {
      const message = formatEnforcedAccept(res, true);
      try {
        agent.steer(userNotice(message));
        task.continuations = res.continuations_used || 1;
        task.finished = false;
        task.phase = "monitor";
        task.outcome = res;
        checkpoint(task);
        return;
      } catch {
        // Fall through to clean stop when steer is unavailable.
      }
    }
    const notice = formatEnforcedAccept(res, false);
    setNotice(task, notice, { diagnosticId: task.lastDiagnosticId, kind: "acceptance", reason: res.status || "unavailable" });
    task.limitation = res.status === "accepted" ? null : diagnosticText(notice, 512);
    task.phase = "settled";
    task.outcome = res;
    task.finished = true;
    checkpoint(task);
  }

  async function prepare(task) {
    if (!diagnosticsActive(registration.config)) {
      task.phase = "monitor";
      checkpoint(task);
      return;
    }
    const experimental = experimentalMode(registration.config);
    const triage = await ask(task, "triage", "", [], task.phase === "unavailable" ? "resume" : "goal");
    task.classification = triage.classification || triage.status;
    if (task.cancelled || triage.status !== "ready" || !Array.isArray(triage.requirements) ||
        (!experimental && !triage.plan)) {
      task.phase = triage.status;
      checkpoint(task);
      return;
    }
    task.requirements = triage.requirements;
    if (experimental) {
      // Experimental review treats extraction as the obligation source and
      // never sends the extractor's synthesized plan for plan review. A real
      // worker plan (exit_plan_mode/todo_write) is reviewed when it appears.
      task.requirementSpecs = normalizeRequirements(triage.requirement_specs || triage.requirements);
      task.extractedPlan = triage.plan || "";
      task.plan = triage.plan || "";
      task.phase = "monitor";
      task.planStatus = null;
      checkpoint(task);
      if (task.workerPlan) await reviewPlan(task, task.workerPlan);
      return;
    }
    await reviewPlan(task, task.workerPlan || triage.plan);
  }

  function isExplicitTurnTask(task) {
    return enforceExplicitMode(registration.config) ||
      task?.explicitBound === true ||
      Boolean(task?.pinnedTaskId) ||
      isExpectedEnforce();
  }

  function confirmTurnStart(task, turn, onConfirmed) {
    // New, resumed, or steering turns on an explicit task must confirm
    // turn_started before executing so any prior accepted receipt is
    // invalidated on the server before the turn runs.
    const turnPayload = Number.isSafeInteger(turn) && turn >= 0 ? { turn } : {};
    const turnEvent = emit(task, "turn_started", turnPayload);
    const confirmTurn = Promise.resolve(turnEvent).then(() => {
      if (task.cancelled) return { blocked: false };
      const state = ensureDeliveryState(task);
      if (isExplicitTurnTask(task) && (!registration.controlToken || (state.failed && !state.historyLostSent))) {
        task.bindFailed = true;
        task.bindError = "turn_start_unavailable";
        recordBridgeFault(registration, "turn_start_unavailable");
        checkpoint(task);
        return { blocked: true, reason: "turn_start_unavailable" };
      }
      return { blocked: false };
    });
    task.ready = confirmTurn.then((res) => (res.blocked || task.cancelled) ? undefined : onConfirmed?.());
    return confirmTurn;
  }

  function resume(task, turn) {
    task.turn = turn;
    task.restored = false;
    task.resumed = true;
    task.finished = false;
    const runFollowUp = () => {
      if (task.phase === "triage" || task.phase === "unavailable") return prepare(task);
      if (task.phase === "plan_review" || task.planStatus === "unavailable") return reviewPlan(task, task.plan);
      if (task.requirements.length) task.phase = "monitor";
    };
    if (isExplicitTurnTask(task)) {
      checkpoint(task);
      return confirmTurnStart(task, turn, runFollowUp);
    }
    const followUp = runFollowUp();
    if (followUp) task.ready = followUp;
    checkpoint(task);
  }

  function isContinuation(text) {
    return /^(?:continue|resume|продолжай|продолжи|продолжить)[.!]?$/iu.test(String(text || "").trim());
  }

  function begin(agent, text, step, turn) {
    const headers = scopeHeadersFromAgent(agent);
    if (!enabled(registration.config) || !headers || off.has(key(agent)) || agent.session?.header?.delegationDepth > 0) return;
    const previous = current(agent);
    if (off.has(key(agent)) || unreadable.has(key(agent))) return;
    // DSH opens a new turn for an explicit continuation after resume.
    // Only an unambiguous owner continuation can inherit the previous goal.
    if (previous?.restored && !previous.runMismatch && !(registration.expectRunContract && !previous.pinnedTaskId)) {
      if (step === 1 && isContinuation(text)) {
        return resume(previous, turn);
      }
      // A bare step or tool continuation does not give permission to resume
      // or to certify empty evidence.
      if (!String(text || "").trim()) return;
    }
    if (previous && step > 1 && previous.turn === turn) {
      if (previous.goal === text) return;
      // Preserve same-turn steering, but discard observations made against
      // the old request. A new turn starts a fresh task.
      text = previous.goal + "\nUser update:\n" + text;
    }
    if (previous) {
      if (previous.notice) clearNotice(previous, "goal_changed");
      previous.cancelled = true;
    }
    if (registration.controlToken) headers["x-witness-control-token"] = registration.controlToken;
    const redactedGoal = redactDiagnostic(text);
    const goal = clipUtf8(redactedGoal.text, 8000);
    if (!goal) return;
    const scopeKey = scopeKeyOf(headers);
    const candidatePinned = previous?.pinnedTaskId
      ? { taskId: previous.pinnedTaskId, runId: previous.runId || null }
      : (registration.pinnedByScope?.get(scopeKey) || null);
    const pinned = candidatePinned && (
      (!candidatePinned.runId && !registration.runId) || candidatePinned.runId === registration.runId
    ) ? candidatePinned : null;
    if (isFailClosed()) {
      const failTask = {
        headers, goal, turn, partial: false,
        requirements: [], requirementSpecs: [], plan: "", workerPlan: previous?.workerPlan,
        evidence: [], evidenceArchive: [], changeSummaries: [], changeSeq: 0, logReads: [], logReadSeq: 0, revision: 0, seq: 0,
        unknownWriter: previous?.unknownWriter,
        untrackedWriter: previous?.untrackedWriter,
        jobs: new Map([...(previous?.jobs || [])].filter(([, job]) => job.mayWrite)
          .map(([id, job]) => [id, { ...job, inherited: true }])),
        trace: [], sourceRevision: 0, detect: createProgressDetector(), phase: "monitor",
        diagnosticSeq: 0, lastDiagnosticId: null, noticeMeta: null,
        continuations: 0, verdictCache: new Map(), limitation: null,
        reviewedPlanRaw: null, reviewedPlanSignature: null, extractedPlan: "",
        bindFailed: true, bindError: registration.failClosedReason || "config_unavailable",
        explicitBound: true,
        ...(pinned ? { pinnedTaskId: pinned.taskId, taskId: pinned.taskId, runId: pinned.runId } : {}),
        ready: Promise.resolve(),
      };
      tasks.set(key(agent), failTask);
      checkpoint(failTask);
      return;
    }
    const inheritedDelivery = pinned
      ? ((previous?.pinnedTaskId === pinned.taskId && previous.deliveryState) ||
          registration.deliveryByTask?.get(pinned.taskId) ||
          {
            queue: Promise.resolve(previous?.pinnedTaskId === pinned.taskId ? previous.delivery : undefined),
            failed: previous?.pinnedTaskId === pinned.taskId && previous.deliveryFailed === true,
            historyLostSent: previous?.pinnedTaskId === pinned.taskId && previous.historyLostSent === true,
          })
      : { queue: Promise.resolve(), failed: false, historyLostSent: false };
    if (pinned) registration.deliveryByTask?.set(pinned.taskId, inheritedDelivery);
    const task = {
      headers, goal, turn, partial: Buffer.byteLength(redactedGoal.text) > 8000 || redactedGoal.redacted ||
        (step > 1 && !!previous?.partial),
      requirements: [], requirementSpecs: [], plan: "", workerPlan: previous?.workerPlan,
      evidence: [], evidenceArchive: [], changeSummaries: [], changeSeq: 0, logReads: [], logReadSeq: 0, revision: 0, seq: 0,
      // A new goal does not stop older background writes. A completion
      // releases the writer but its output belongs to the previous goal.
      unknownWriter: previous?.unknownWriter,
      untrackedWriter: previous?.untrackedWriter,
      jobs: new Map([...(previous?.jobs || [])].filter(([, job]) => job.mayWrite)
        .map(([id, job]) => [id, { ...job, inherited: true }])),
      trace: [], sourceRevision: 0, detect: createProgressDetector(), phase: "triage",
      diagnosticSeq: 0, lastDiagnosticId: null, noticeMeta: null,
      continuations: pinned ? (previous?.continuations || 0) : 0, verdictCache: new Map(), limitation: null,
      reviewedPlanRaw: null, reviewedPlanSignature: null, extractedPlan: "",
      deliveryState: inheritedDelivery,
      delivery: inheritedDelivery.queue,
      deliveryFailed: inheritedDelivery.failed,
      historyLostSent: inheritedDelivery.historyLostSent,
      ...(pinned ? {
        pinnedTaskId: pinned.taskId,
        taskId: pinned.taskId,
        runId: pinned.runId,
        explicitBound: true,
        taskStartedEmitted: previous?.taskStartedEmitted === true,
      } : {}),
    };
    tasks.set(key(agent), task);
    checkpoint(task);
    const shouldBindRun = !pinned && Boolean(registration.runId) &&
      (registration.expectRunContract || enforceExplicitMode(registration.config));
    if (shouldBindRun) {
      const runId = registration.runId;
      const bindPromise = (async () => {
        const res = await postJsonResult(
          registration.base,
          "/witness/run-bind",
          { run_id: runId },
          SNAPSHOT_EVENT_TIMEOUT_MS,
          task.headers,
        );
        if (task.cancelled) return;
        if (res.ok && typeof res.data?.task_id === "string" && res.data.task_id) {
          const bound = {
            taskId: res.data.task_id,
            runId,
            contractId: res.data.contract_id || null,
            contractRevision: res.data.contract_revision ?? 1,
          };
          task.pinnedTaskId = bound.taskId;
          task.taskId = bound.taskId;
          task.runId = runId;
          task.explicitBound = true;
          task.taskStartedEmitted = true;
          registration.deliveryByTask?.set(bound.taskId, ensureDeliveryState(task));
          registration.pinnedByScope?.set(scopeKey, bound);
          checkpoint(task);
          emit(task, "task_started", { workspace_root: workspaceOf() });
          for (const job of task.jobs.values()) {
            job.writerId = randomUUID();
            emit(task, "writer_started", { writer_id: job.writerId, tool: "background" });
          }
          if (task.untrackedWriter === true) {
            emit(task, "writer_started", { writer_id: `unknown-${randomUUID()}`, tool: "background" });
          }
          return;
        }
        if (!registration.expectRunContract && res.status === 404) {
          emit(task, "task_started", { workspace_root: workspaceOf() });
          for (const job of task.jobs.values()) {
            job.writerId = randomUUID();
            emit(task, "writer_started", { writer_id: job.writerId, tool: "background" });
          }
          if (task.untrackedWriter === true) {
            emit(task, "writer_started", { writer_id: `unknown-${randomUUID()}`, tool: "background" });
          }
          return;
        }
        task.bindFailed = true;
        task.bindError = res.ok
          ? "invalid_run_bind_response"
          : (res.status === 409 ? "run_id_already_bound" : `run_bind_http_${res.status || "error"}`);
        task.explicitBound = true;
        task.phase = "monitor";
        recordBridgeFault(registration, task.bindError);
        checkpoint(task);
        return { blocked: true, reason: task.bindError };
      })();
      task.ready = bindPromise.then((res) => (res?.blocked || task.bindFailed || task.cancelled) ? undefined : prepare(task));
      return bindPromise;
    }
    if (!pinned || !task.taskStartedEmitted) {
      if (pinned) task.taskStartedEmitted = true;
      emit(task, "task_started", { workspace_root: workspaceOf() });
      for (const job of task.jobs.values()) {
        job.writerId = randomUUID();
        emit(task, "writer_started", { writer_id: job.writerId, tool: "background" });
      }
      if (task.untrackedWriter === true) {
        emit(task, "writer_started", { writer_id: `unknown-${randomUUID()}`, tool: "background" });
      }
      if (!pinned) {
        task.ready = prepare(task);
        return;
      }
    }
    return confirmTurnStart(task, turn, () => prepare(task));
  }

  function checkProgress(task, signal) {
    if (task.checking || task.finished) return;
    const revision = task.sourceRevision;
    task.checking = true;
    task.ready.then(async () => {
      if (revision !== task.sourceRevision || task.finished || task.cancelled) return;
      const answer = await ask(task, "course_check", signal, [], "progress_signal");
      if (revision !== task.sourceRevision || task.finished || task.cancelled) return;
      task.course = answer.status;
      checkpoint(task);
      if (answer.status === "advise") {
        setNotice(task, `Course check (${signal}). ${diagnosticText(answer.summary, 1000)}`, {
          diagnosticId: answer.diagnostic_id, kind: "course_check", reason: signal,
        });
      }
    }).finally(() => { task.checking = false; });
  }

  function observeCheckResult(task, counters, exec, result, { experimental, start }) {
    const value = result?.value;
    if (!value || typeof value !== "object") return;
    const invocation = checkInvocationFromResult(exec, value);
    let classification = null;
    try {
      classification = classifyCheckInvocation({
        program: invocation.program,
        args: invocation.args,
        workdir: invocation.workdir,
        workspace: workspaceOf(),
      });
    } catch {
      classification = null;
    }
    if (!classification || typeof classification !== "object") {
      classification = {
        verifier_kind: "unknown",
        verification_scope: "non_proof",
        proof_eligible: false,
        eligibility_reason: "classification_error",
        may_mutate: true,
        test_runner: null,
        normalized_invocation: "",
      };
    }
    const statusRaw = typeof value.status === "string" ? value.status : "";
    const authorization = typeof value.authorization === "string" ? value.authorization : "";
    const checkId = typeof value.check_id === "string" && value.check_id
      ? value.check_id : (exec?.callId != null ? String(exec.callId) : "");
    const unpinnedCheck = Boolean(checkId && task.unpinnedChecks?.delete(checkId));
    const effectiveEligible = !unpinnedCheck && classification.proof_eligible === true && value.proof_eligible === true;
    const classScope = typeof classification.verification_scope === "string"
      ? classification.verification_scope : "non_proof";
    const effectiveScope = ["filtered", "non_proof"].includes(value.verification_scope)
      ? value.verification_scope : classScope;
    const pendingWriter = task.unknownWriter === true ||
      Array.from(task.jobs.values()).some((job) => job.mayWrite);
    const revisionChanged = Number.isFinite(value.start_revision) &&
      Number.isFinite(value.end_revision) && value.start_revision !== value.end_revision;
    const dispatchStale = !!start && typeof start.revision === "number" &&
      start.revision !== task.revision;
    const stale = value.freshness === "stale" || revisionChanged || dispatchStale;
    let status = "unverified";
    let ok = false;
    let reason = "";
    let discardedReason = "";
    if (stale) {
      status = "stale";
      reason = "stale";
      discardedReason = typeof value.invalidation_reason === "string" && value.invalidation_reason
        ? value.invalidation_reason
        : (revisionChanged ? "concurrent_mutation" : "stale");
    } else if (["failed", "signaled", "timeout"].includes(statusRaw)) {
      status = "failed";
      reason = statusRaw === "failed" ? "check_failed" : `check_${statusRaw}`;
    } else if (statusRaw === "zero_tests" || value.zero_tests === true) {
      status = "unverified";
      reason = "zero_tests";
    } else if (["cancelled", "denied", "spawn_error", "infrastructure_error"]
      .includes(statusRaw) || authorization === "denied") {
      status = "unavailable";
      reason = statusRaw || "denied";
    } else if (authorization !== "allowed") {
      status = "unavailable";
      reason = "authorization_not_allowed";
    } else if (statusRaw === "passed") {
      if (value.freshness === "fresh" && effectiveEligible &&
          effectiveScope !== "non_proof" && !pendingWriter &&
          value.cleanup_incomplete !== true &&
          value.zero_tests !== true && value.exit_code === 0 && !value.signal) {
        status = "verified";
        ok = true;
        reason = "observed_success";
      } else {
        status = "unverified";
        reason = value.freshness !== "fresh" ? "freshness_unknown" :
          pendingWriter ? "pending_writer" :
          value.exit_code !== 0 ? "nonzero_exit" :
          value.signal ? "signaled" :
          !effectiveEligible
            ? (classification.eligibility_reason || value.eligibility_reason || "not_proof_eligible")
            : "unverified";
      }
    } else {
      status = "unverified";
      reason = statusRaw ? `check_${statusRaw}` : "unknown_check_status";
    }
    const preLaunch = isPreLaunchCheckStatus(
      statusRaw,
      value.process_spawned,
      value.cleanup_incomplete,
    );
    const cleanupIncomplete = value.cleanup_incomplete === true;
    const postSpawnUncertain = cleanupIncomplete ||
      ((statusRaw === "cancelled" || statusRaw === "infrastructure_error") &&
        value.process_spawned === true);
    const mutating = postSpawnUncertain ||
      (!preLaunch && authorization === "allowed" &&
        classification.may_mutate !== false);
    if (mutating) {
      if (experimental) {
        const impact = applyAddressableMutation(task, {
          tool: "bash",
          name: "run_check",
          command: normalizedCheckInvocation(value.normalized_invocation, invocation),
          sourceWrite: true,
          paths: [],
        });
        staleLogReads(task);
        counters.invalidated_stale += impact.invalidated.length;
      } else {
        counters.invalidated_stale += task.evidence.length;
        task.evidence = [];
        task.logReads = [];
      }
      task.revision++;
      task.sourceRevision++;
      task.trace = [];
      clearNotice(task, "source_changed");
      task.course = null;
      task.outcome = null;
      task.finished = false;
    }
    counters.eligible++;
    const checkSeq = typeof value.check_seq === "number" && Number.isFinite(value.check_seq)
      ? value.check_seq : null;
    const exitCode = typeof value.exit_code === "number" && Number.isFinite(value.exit_code)
      ? value.exit_code : null;
    const normalizedInvocation = normalizedCheckInvocation(value.normalized_invocation, invocation);
    const taskId = taskIdentity(task);
    const eligibilityReason = !effectiveEligible
      ? (classification.eligibility_reason || value.eligibility_reason || "not_proof_eligible")
      : (value.eligibility_reason ?? classification.eligibility_reason ?? null);
    const provenance = {
      check_id: checkId,
      task_id: taskId,
      session_id: task.headers?.["x-witness-session"] || "",
      agent_id: task.headers?.["x-witness-agent"] || "",
      verifier_kind: classification.verifier_kind || value.verifier_kind || "unknown",
      normalized_invocation: normalizedInvocation,
      invocation: checkInvocationMetadata(invocation, workspaceOf()),
      test_outcome: shadowTestOutcome(classification, value),
      workdir: typeof value.workdir === "string" && value.workdir
        ? value.workdir : invocation.workdir,
      verification_scope: effectiveScope,
      start_revision: Number.isSafeInteger(value.start_revision) && value.start_revision >= 0
        ? value.start_revision : null,
      end_revision: Number.isSafeInteger(value.end_revision) && value.end_revision >= 0
        ? value.end_revision : null,
      workspace_revision: Number.isSafeInteger(value.workspace_revision) && value.workspace_revision >= 0
        ? value.workspace_revision : null,
      check_seq: checkSeq,
      status: statusRaw || "unknown",
      exit_code: exitCode,
      signal: typeof value.signal === "string" && value.signal ? value.signal : null,
      duration_ms: typeof value.duration_ms === "number" && Number.isFinite(value.duration_ms)
        ? value.duration_ms : null,
      log_path: typeof value.log_path === "string" ? value.log_path : null,
      log_status: typeof value.log_status === "string" ? value.log_status : null,
      log_complete: value.log_complete === true,
      truncated: value.truncated === true,
      log_truncated: value.log_truncated === true,
      zero_tests: value.zero_tests === true,
      freshness: stale ? "stale" : (typeof value.freshness === "string" ? value.freshness : "unknown"),
      invalidation_reason: stale ? discardedReason :
        (typeof value.invalidation_reason === "string" ? value.invalidation_reason : null),
      authorization: authorization || null,
      cleanup_incomplete: cleanupIncomplete,
      proof_eligible: effectiveEligible,
      eligibility_reason: eligibilityReason,
    };
    const commandText = normalizedInvocation || checkInvocationText(invocation.program, invocation.args);
    const rawTail = typeof value.output_tail === "string" ? value.output_tail : "";
    const scrubbedTail = rawTail
      ? clipUtf8Tail(redactDiagnostic(rawTail).text, WIRE_LIMITS.outputTailBytes)
      : "";
    const meta = [
      statusRaw || status,
      exitCode !== null ? `exit ${exitCode}` : "",
      checkSeq !== null ? `seq ${checkSeq}` : "",
      reason,
    ].filter(Boolean).join(" ");
    const text = scrubbedTail
      ? diagnosticText(`${commandText} [${meta}]\n${scrubbedTail}`, 1550)
      : diagnosticText(`${commandText} [${meta}]`, 380);
    let entry = normalizeEvidence({
      id: `r${task.revision}-${++task.seq}`,
      tool: "run_check",
      text,
      ok,
      status,
      reason,
      revision: String(task.revision),
      phase: stale ? "pre_edit" : "current",
      ...(scrubbedTail ? { output_tail: scrubbedTail } : {}),
      ...(discardedReason ? { discarded_reason: discardedReason } : {}),
      command: commandText,
      path: "",
      check: provenance,
    }, 0, Date.now());
    const wasStarted = Boolean(checkId && task.openChecks?.delete(checkId));
    const [host] = wireEvidence([entry]);
    if (mutating) emit(task, "mutation_observed", { paths: [], source: "run_check" });
    if (host?.check && wasStarted) emit(task, "check_finished", {
      check_id: checkId, status: pendingWriter ? "pending_writer" : statusRaw,
      check: host.check, output_tail: scrubbedTail,
    });
    recordEvidence(task, entry, commandText);
    const applied = task.evidence.includes(entry);
    if (applied) {
      counters.recorded++;
      task.outcome = null;
      task.finished = false;
      task.trace.push(entry);
      if (task.trace.length > 12) task.trace.shift();
    }
  }

  function observe(exec, result) {
    const task = tasks.get(key(exec.agent));
    if (!task || task.cancelled || exec.name.startsWith("witness_")) return;
    const rawName = String(exec.name || "").toLowerCase();
    let checkRecordKey = "";
    if (isCheckTool(rawName)) {
      const checkValue = result?.value;
      const checkId = checkValue && typeof checkValue === "object" &&
        typeof checkValue.check_id === "string" && checkValue.check_id
        ? checkValue.check_id : "";
      checkRecordKey = checkId || (exec?.callId != null ? String(exec.callId) : "");
      if (checkRecordKey) {
        task.recordedChecks = task.recordedChecks instanceof Set
          ? task.recordedChecks : new Set();
        if (task.recordedChecks.has(checkRecordKey)) return;
        task.recordedChecks.add(checkRecordKey);
        if (task.recordedChecks.size > 512) {
          task.recordedChecks.delete(task.recordedChecks.values().next().value);
        }
      }
    }
    const counters = funnelCounters(task);
    counters.tool_results++;
    // A call skipped before dispatch never ran; it is not a failure,
    // observation or mutation even if a host synthesizes a result for it.
    if (resultErrorCode(result) === "ABORTED_BEFORE_DISPATCH") {
      counters.dropped_aborted++;
      checkpoint(task);
      return;
    }
    const experimental = experimentalMode(registration.config);
    const name = rawName;
    const args = argsOf(exec);
    const start = starts.get(exec);
    const late = start && start.task !== task;
    if (isCheckLogTool(rawName)) {
      if (late) return;
      recordCheckLogRead(task, exec, result);
      checkpoint(task);
      return;
    }
    if (late && !isShell(name) && name !== "job_output" && !EDIT_TOOLS.has(name)) return;
    if (isCheckTool(name)) {
      observeCheckResult(task, counters, exec, result, { experimental, start });
      checkpoint(task);
      return;
    }
    const dispatched = !!start;
    const origin = name === "job_output" ? task.jobs.get(jobIdOf(exec)) : start;
    const priorWriters = isShell(name) && task.jobs.size >= 64
      ? [...task.jobs.values()].filter(job => job.mayWrite) : [];
    const body = backgroundJobBody(exec, result, task.jobs, 64, !dispatched);
    if (priorWriters.some(job => !Array.from(task.jobs.values()).includes(job))) task.unknownWriter = true;
    if (!body) return;
    if (name === "job_output" && (!origin || body.tool !== "bash")) return;
    const failed = result?.isError === true || (body.exit_code != null && body.exit_code !== 0);
    let trackedBackgroundJob = isShell(name) && body.exit_code == null
      && Boolean(task.jobs.get(result?.value?.jobId || backgroundLaunch(resultText(result))));
    let trackedBackgroundWriter = false;
    if (isShell(name) && body.exit_code == null) {
      const job = task.jobs.get(result?.value?.jobId || backgroundLaunch(resultText(result)));
      if (job) {
        job.writerId = start?.writerId;
        job.revision = start?.revision;
        job.inherited = !!late;
        job.mayWrite = workspaceWrite(name, body);
        trackedBackgroundWriter = !failed && !!job.writerId;
      }
    }
    if (name === "todo_write" || name === "exit_plan_mode") {
      const plan = diagnosticText(args.plan || JSON.stringify(args.todos), 8000);
      if (plan && !result?.isError && task.workerPlan !== plan) {
        task.workerPlan = plan;
        if (experimental) {
          // Review a real worker plan when it materially changes, including
          // significant todo_write edits after a plan remark. Status-only
          // todo flips and repeated ticks never call the judge.
          if (task.requirements.length) {
            const reviewed = task.reviewedPlanRaw || "";
            const baseline = reviewed || task.extractedPlan || "";
            const significant = reviewed
              ? planChangedSignificantly(reviewed, plan)
              : planChangedSignificantly(baseline, plan) || planSignature(baseline) !== planSignature(plan);
            if (significant && planSignature(reviewed) !== planSignature(plan)) {
              task.ready = task.ready.then(() => {
                if (task.cancelled || !task.requirements.length || task.workerPlan !== plan ||
                    planSignature(task.reviewedPlanRaw || "") === planSignature(plan)) return;
                return reviewPlan(task, plan);
              });
            }
          }
        } else if (name === "exit_plan_mode" && task.requirements.length && task.plan !== plan) {
          // A todo status flip is not a new plan. Only an explicit plan exit
          // starts another review; prepare() uses the latest worker plan.
          task.ready = task.ready.then(() => {
            if (task.requirements.length && task.plan !== plan && task.workerPlan === plan) {
              return reviewPlan(task, plan);
            }
          });
        }
      }
      return;
    }
    const concurrentWrite = origin && origin.revision !== task.revision;
    // Restored jobs retain the writer flag but no command text.
    let write = (origin?.inherited && origin.mayWrite) || workspaceWrite(body.tool, body);
    const untrackedBackgroundShell = isShell(name) && body.exit_code == null && !failed && !trackedBackgroundJob;
    if (untrackedBackgroundShell) {
      task.unknownWriter = true;
      task.untrackedWriter = true;
      if (!origin?.writerId) {
        emit(task, "writer_started", { writer_id: `unknown-${randomUUID()}`, tool: name });
      }
    } else if (origin?.writerId && !late && !trackedBackgroundWriter) {
      emit(task, "writer_finished", {
        writer_id: origin.writerId,
        mutated: !!write,
        paths: fsOperands(exec).slice(0, 32),
      });
    } else if (write && (!origin?.writerId || late)) {
      emit(task, "mutation_observed", { paths: fsOperands(exec).slice(0, 32), source: name });
    }
    const shell = isShell(body.tool);
    if (shell && scratchCleanup(body.command)) {
      checkpoint(task);
      return;
    }
    const classes = [];
    if (shell) {
      for (const part of splitSegments(stripOutputRedirects(stripSinkRedirects(body.command)))) {
        if (!segmentVerifier(part.trim(), 0)) continue;
        const field = /\b(?:fmt|rustfmt)\b/.test(part) ? "seg_fmt" :
          /\bdiff\b/.test(part) ? "seg_diff" : /\bclippy\b/.test(part) ? "seg_lint" :
          /\btest\b/.test(part) ? "seg_test" : "seg_other";
        counters[field] = (counters[field] || 0) + 1;
        classes.push(field.slice(4));
      }
    }
    const mixed = shell && write && mixedChecks(body.command);
    const masked = shell && !andParts(stripOutputRedirects(stripSinkRedirects(body.command))) &&
      containsVerifier(body.command);
    const changedPath = (() => {
      try {
        const operands = fsOperands(exec);
        return operands[0] || args.file_path || args.path || args.filePath || "";
      } catch {
        return "";
      }
    })();
    if (experimental) {
      const mutationEvent = {
        tool: isShell(body.tool) ? "bash" : name,
        name,
        command: shell ? body.command : "",
        sourceWrite: shell && write && (origin?.inherited || masked || !!mixed || knownSourceWriter(body.command)),
        path: changedPath,
        paths: fsOperands(exec),
      };
      const invalidatingFailure = dispatched && isShell(body.tool) && failureInvalidates(body.command, failed);
      if (write || invalidatingFailure) {
        // Targeted invalidation: read-only Python and shell reads never clear
        // a remote API/catalog confirmation; docs edits leave code checks;
        // code edits stale related checks and source observations.
        const impact = applyAddressableMutation(task, mutationEvent);
        counters.invalidated_stale += impact.invalidated.length;
        if (impact.kind === "read_only") write = false;
        else if (impact.kind !== "check") staleLogReads(task);
        if (invalidatingFailure || write) {
          task.outcome = null;
          task.finished = false;
        }
        if (write) task.revision++;
      }
    } else {
      if (dispatched && isShell(body.tool) && failureInvalidates(body.command, failed)) {
        counters.invalidated_stale += task.evidence.length;
        task.evidence = [];
        task.logReads = [];
        task.outcome = null;
        task.finished = false;
      }
      // Only a concrete workspace write invalidates evidence. Builds,
      // staging, commits and verifier pipelines leave the source intact.
      if (write) {
        task.revision++;
        counters.invalidated_stale += task.evidence.length;
        task.evidence = [];
        task.logReads = [];
        task.outcome = null;
        task.finished = false;
      }
    }
    if (late || origin?.inherited) {
      if (origin?.inherited) {
        task.jobs.delete(jobIdOf(exec));
        if (!task.untrackedWriter && !Array.from(task.jobs.values()).some((job) => job.mayWrite)) {
          task.unknownWriter = false;
        }
      }
      checkpoint(task);
      return;
    }
    if (origin && origin.revision !== task.revision && !write) {
      counters.dropped_concurrent = (counters.dropped_concurrent || 0) + 1;
      checkpoint(task);
      return;
    }

    const droppedMasked = dispatched && masked && body.exit_code != null;
    const chain = shell && !write && !failed && body.exit_code === 0 && verificationKind(body.command, 0)
      ? andParts(stripOutputRedirects(stripSinkRedirects(body.command))).filter(part => segmentVerifier(part.trim(), 0)) : [];
    const sequence = chain.length > 1 ? { tail: chain.map(part => part.trim()), before: 0 } : mixed;
    const ordered = dispatched && sequence && !failed && body.exit_code === 0 && !concurrentWrite;
    const verifier = shell && verificationKind(body.command, body.exit_code);
    const check = verifier ? stripOutputRedirects(stripSinkRedirects(body.command)).trim() : body.command;
    const changed = write || (verifier && !failed);
    if (changed) {
      task.sourceRevision++;
      task.trace = [];
      clearNotice(task, "source_changed");
      task.course = null;
    }
    const signal = task.detect({ name, arguments: args, result, failed, revision: task.sourceRevision });
    const pendingWriter = task.unknownWriter || Array.from(task.jobs.values()).some(job => job.mayWrite);
    if (classes.length) {
      const counts = {};
      for (const [index, category] of classes.entries()) {
        const outcome = !dispatched ? "non_proof" : droppedMasked ? "masked_exit" :
          ordered && index < sequence.before ? "before_write" : pendingWriter ? "pending_writer" :
          failed ? "failed" : ordered || verifier ? "passed" : "non_proof";
        const key = category + "." + outcome;
        counts[key] = (counts[key] || 0) + 1;
      }
      trace(task, "evidence_segments", { kind: "tool", detail: JSON.stringify(counts) });
    }
    if (droppedMasked || ordered) {
      if (droppedMasked) {
        counters.dropped_masked_exit++;
      } else {
        // One tool result may supply several independently addressable checks.
        counters.additional_checks += sequence.before + sequence.tail.length - 1;
        counters.dropped_before_write += sequence.before;
        counters.eligible += sequence.tail.length;
        if (!pendingWriter) {
          for (const command of sequence.tail) {
            // Combined stdout cannot be attributed to an individual segment.
            const entry = { id: `r${task.revision}-${++task.seq}`, tool: body.tool,
              text: `${diagnosticText(command, 380)} [exit 0]`, ok: true };
            recordEvidence(task, experimental ? normalizeEvidence({ ...entry, command,
              scope: { kind: "local_check", resource: "code", command },
              reason: "observed_success" }) : entry, command);
            counters.recorded++;
          }
        }
      }
      checkpoint(task);
      if (signal) checkProgress(task, signal);
      return;
    }
    if (EDIT_TOOLS.has(name) && !failed && write) {
      recordEditSummary(task, exec, args, result);
    }
    const text = resultText(result).replace(/\[(?:exit code|status):[^\]\n]+\]\s*$/i, "").trim();
    const content = evidenceText(text, 1550);
    let observation = "";
    let proof = false;
    if (!dispatched) {
      observation = "Policy denied or cancelled this tool before dispatch.";
    } else if (result?.content?.some(block => block.type === "image")) {
      // Only a digest of the visual state is useful to the course judge.
      // An attachment or screenshot marker cannot prove an outcome.
      const block = result.content.find(block => block.type === "image");
      const data = block.attachment?.attachmentId || block.data;
      if (typeof data === "string" || data instanceof Uint8Array) {
        observation = "Image state " + createHash("sha256").update(data).digest("hex").slice(0, 16);
      }
    } else if (content && content !== "[redacted]") {
      if (isShell(body.tool) && body.exit_code != null) {
        const inspection = body.mutation === "unchanged";
        const echoed = /\b(?:echo|printf)\b/i.test(body.command);
        // A bare echo/printf is never proof. An echo suffix after a real
        // verifier is covered by that verifier's exit status, but the echoed
        // text itself is omitted from the citation.
        const display = echoed
          ? body.command.replace(/\s*(?:&&|\|\|)\s*(?:echo|printf)\b[^\n]*$/i, "").trim()
          : body.command;
        if (verifier && !failed && echoed) {
          observation = `${diagnosticText(display || body.command, 380)} [exit ${body.exit_code}]`;
          proof = true;
        } else if (verifier || (inspection && !echoed)) {
          observation = `${diagnosticText(body.command, 380)} [exit ${body.exit_code}]\n${content}`;
          proof = !failed;
        }
      } else if ((FS_SEARCH_TOOLS.has(name) && !EDIT_TOOLS.has(name)) || name === "web_fetch") {
        observation = `${diagnosticText(fsOperands(exec).join(" "), 320)}\n${content}`;
        proof = !failed;
      }
    }
    // A quiet verifier can still prove its exit status even when its
    // captured content is empty or was fully redacted.
    if (!observation && verifier && !failed && body.exit_code === 0) {
      observation = `${diagnosticText(body.command, 380)} [exit 0]`;
      proof = true;
    }
    if (!observation && failed) observation = content || "Tool failed.";
    if (!observation && isShell(body.tool) && args.description) {
      // Distinguish different GUI hypotheses between identical screenshots.
      // An agent-supplied description can only contextualize a course check.
      observation = "Unverified action description: " + diagnosticText(args.description, 320);
    }
    if (!observation && signal) observation = signal;
    if (observation) {
      if (dispatched) counters.eligible++;
      if (proof && pendingWriter) proof = false;
      let entry = { id: `r${task.revision}-${++task.seq}`, tool: body.tool, text: observation, ok: proof };
      if (experimental) {
        entry = normalizeEvidence({
          ...entry,
          command: isShell(body.tool) ? check : undefined,
          scope: verifier ? { kind: "local_check", resource: "code", command: check } : undefined,
          path: changedPath || undefined,
          status: proof ? "verified" : failed ? "failed" : "unverified",
          reason: proof ? "observed_success" : failed ? "observation_failed" : "observation",
        });
      }
      task.trace.push(entry);
      if (task.trace.length > 12) task.trace.shift();
      if (proof || (dispatched && failed && (body.mutation === "unchanged" || containsVerifier(body.command)))) {
        task.outcome = null;
        task.finished = false;
        counters.recorded++;
        recordEvidence(task, entry, (verifier || containsVerifier(body.command)) ? check : "");
      }
    }
    checkpoint(task);
    if (signal) checkProgress(task, signal);
  }

  async function finish(agent) {
    const task = tasks.get(key(agent));
    if (!task || task.finished || task.restored) return;
    await task.ready;
    if (task.cancelled) return;
    if (isFailClosed() || task.bindFailed || (isExpectedEnforce() && !registration.config)) {
      task.finished = true;
      handleEnforcedAccept(
        task,
        agent,
        failClosedResult(task.bindError || registration.failClosedReason || "config_unavailable"),
      );
      return;
    }
    const enforceExplicit = enforceExplicitMode(registration.config) || task.explicitBound === true;
    let serverBypassed = false;
    if (enforceExplicit) {
      const revision = task.revision;
      const evidence = task.evidence;
      await emit(task, "report_submitted", { report_text: task.claim || "" });
      const accepted = await requestServerAccept(task, task.claim || "");
      if (revision !== task.revision || task.evidence !== evidence || task.cancelled) return;
      if (accepted._server_enforced) {
        task.finished = true;
        handleEnforcedAccept(task, agent, accepted);
        return;
      }
      if (task.explicitBound === true) {
        task.finished = true;
        handleEnforcedAccept(task, agent, failClosedResult("explicit_contract_missing"));
        return;
      }
      serverBypassed = true;
    }
    if (!task.requirements.length) {
      if (!serverBypassed) await emit(task, "report_submitted", { report_text: task.claim || "" });
      return evaluate(task, "fallback");
    }
    const experimental = experimentalMode(registration.config);
    const activeEvidence = (task.evidence || []).filter(entry => entry?.status !== "stale");
    if (task.resumed && activeEvidence.length === 0 && (!experimental || !task.revision || task.unknownWriter ||
        Array.from(task.jobs.values()).some(job => job.mayWrite))) {
      if (!serverBypassed) await emit(task, "report_submitted", { report_text: task.claim || "" });
      await evaluate(task, "turn_stop");
      task.phase = "monitor";
      setNotice(task, "Resume needs a fresh observation or check before acceptance.", {
        diagnosticId: task.lastDiagnosticId, kind: "resume", reason: "resume_without_evidence",
      });
      checkpoint(task);
      return;
    }
    task.finished = true;
    task.phase = "acceptance";
    const revision = task.revision;
    const evidence = task.evidence;
    const response = await ask(task, "acceptance", task.claim, [], "turn_stopping", serverBypassed);
    if (revision !== task.revision || task.evidence !== evidence || task.cancelled) return;
    if (!experimental) {
      task.phase = "settled";
      task.outcome = response;
      checkpoint(task);
      return;
    }
    if (response.status === "unavailable") {
      // A timeout or unavailable judge never blocks completion. Record the
      // limitation explicitly and finish without another step.
      task.phase = "settled";
      task.outcome = response;
      task.limitation = diagnosticText(`review_unavailable: ${response.summary || "diagnostic unavailable"}`, 512);
      trace(task, "completion_unavailable", {
        diagnosticId: response.diagnostic_id, kind: "acceptance",
        reason: "unavailable", detail: task.limitation,
      });
      checkpoint(task);
      return;
    }
    const checks = activeEvidence.filter(e => e.scope?.kind === "local_check");
    const hasMutation = task.revision > 0 || (task.changeSummaries?.length || 0) > 0 ||
      task.unknownWriter === true || Array.from(task.jobs.values()).some(job => job.mayWrite);
    const missingCheck = hasMutation && !checks.length && task.classification !== "read_only";
    const failedChecks = checks.filter(e => !e.ok);
    const failedCheck = failedChecks.length > 0;
    const isExpectedNonZeroExit = (entry) => {
      if (entry.status !== "failed") return false;
      if (entry.tool === "run_check") {
        if (entry.reason !== "check_failed") return false;
        if (entry.check?.signal) return false;
        const code = entry.check?.exit_code;
        return Number.isInteger(code) && code > 0 && code !== 124 && code < 128;
      }
      if (entry.reason !== "observation_failed") return false;
      const header = String(entry.text || "").split("\n", 1)[0];
      const match = header.match(/\[exit (-?\d+)\]\s*$/);
      if (!match) return false;
      const code = Number.parseInt(match[1], 10);
      return Number.isInteger(code) && code > 0 && code !== 124 && code < 128;
    };
    const onlyExpectedExitFailures = failedCheck && failedChecks.every(isExpectedNonZeroExit);
    const expectedDiagnosticFailure = !hasMutation && onlyExpectedExitFailures &&
      isReadOnlyDiagnosticGoal(task) && response.status !== "failed";
    const blockingFailedCheck = failedCheck && !expectedDiagnosticFailure;
    const fixable = ["failed", "unverified"].includes(response.status) || blockingFailedCheck ||
      (missingCheck && task.claim && checkIntent(task.claim).requires);
    const inspection = (!hasMutation && !failedCheck &&
      (task.classification === "read_only" || task.classification === "unclassified" ||
       activeEvidence.some(e => e.ok && versionProbe(e.command)))) || expectedDiagnosticFailure;
    const gap = !inspection && (response.status === "failed" || blockingFailedCheck || missingCheck ||
      (!activeEvidence.length && !task.funnel?.tool_results));
    if (fixable && gap && (task.continuations || 0) < 1 && !task.partial && typeof agent.steer === "function") {
      const items = (response.items || [])
        .filter(item => ["failed", "unverified"].includes(item.status)).slice(0, 6);
      const issueText = [response.summary, ...items.map(formatItem)].filter(Boolean).join("\n");
      const message = clipUtf8(
        `Review attempt 1 of 1. Address these unresolved completion items, run the missing local verification, or report the concrete limitation honestly.\n${issueText}`,
        2000,
      );
      try {
        setNotice(task, message, {
          diagnosticId: response.diagnostic_id, kind: "acceptance", reason: "bounded_continuation",
        });
        const notice = task.notice;
        task.notice = null;
        task.noticeMeta = null;
        agent.steer(userNotice(notice));
        task.continuations = (task.continuations || 0) + 1;
        task.finished = false;
        task.phase = "monitor";
        task.outcome = response;
        task.lastNoticeDelivered = { diagnosticId: response.diagnostic_id, kind: "acceptance" };
        trace(task, "notice_delivered", {
          diagnosticId: response.diagnostic_id, kind: "acceptance", reason: "continuation_steer",
        });
        trace(task, "continuation_requested", {
          diagnosticId: response.diagnostic_id, kind: "acceptance",
          reason: response.status, detail: issueText.slice(0, 1024),
        });
        checkpoint(task);
        return;
      } catch {
        // A host without a working steer falls through to an honest stop.
      }
    }
    if (fixable) {
      task.limitation = diagnosticText(
        `unresolved_after_${task.continuations || 0}_continuations: ${response.summary || response.status}`,
        512,
      );
      trace(task, "completion_limited", {
        diagnosticId: response.diagnostic_id, kind: "acceptance",
        reason: !gap ? "no_verification_gap" : task.partial ? "partial_goal" : (task.continuations || 0) >= 1
          ? "continuation_exhausted" : "steer_unavailable",
        detail: task.limitation,
      });
    } else {
      task.limitation = null;
    }
    task.phase = "settled";
    task.outcome = response;
    task.finished = true;
    checkpoint(task);
  }

  const descriptions = {
    acceptance: "Check each owner requirement against observed current tool results.",
    fact_check: "Check the supplied claims (items) against observed sources.",
    review: "Review observed changes and checks against the task or supplied criteria (items).",
    context: "Select relevant sources from supplied items or observed results.",
    search_relevance: "Assess relevance of candidate search results (items) for the owner request.",
  };
  const tools = Object.entries(descriptions).map(([kind, description]) =>
    tool("witness_" + kind, description, kind === "acceptance" ? {} : {
      context: { type: "string" },
      items: { type: "array", items: { type: "string" }, maxItems: 24 },
    }, kind === "fact_check" ? ["items"] : [], async (args, run) => {
      const task = current(run?.agent);
      if (!task) return { verdict: "unavailable", summary: "No active owner task.", findings: [] };
      await task.ready;
      if (task.resumed && task.evidence.length === 0) {
        if (kind === "acceptance") {
          await emit(task, "report_submitted", { report_text: task.claim || "" });
          await evaluate(task, "fallback");
        }
        return { verdict: "unavailable", summary: "Resume needs a fresh observation or check.", findings: [] };
      }
      const items = kind === "acceptance" ? [] : (args?.items || []).map((item) => diagnosticText(item, 1600));
      const revision = task.revision;
      const evidence = task.evidence;
      const response = await ask(task, kind, kind === "acceptance" ? task.claim : args?.context, items, "tool_call");
      if (task.cancelled || task.revision !== revision || task.evidence !== evidence) {
        return { verdict: "unavailable", summary: "Workspace or goal changed.", findings: [] };
      }
      if (response._server_enforced) {
        return { verdict: response.status, findings: response.remaining || [], summary: formatEnforcedAccept(response, false) };
      }
      const findings = response.items || [];
      return {
        verdict: response.status, findings,
        summary: [kind === "acceptance" && acceptanceCounts(response), response.summary,
          ...findings.map(formatItem)].filter(Boolean).join("\n"),
      };
    }, ["verdict", "summary", "findings"]));

  function acceptanceCounts(result) {
    if (!result || !["unverified", "failed"].includes(result.status)) return "";
    const items = result.items || [];
    const count = (...statuses) => items.filter(item => statuses.includes(item.status)).length;
    const failed = count("failed", "defect");
    const unverified = count("unverified", "missing", "uncertain");
    const notApplicable = count("not_applicable");
    const stale = count("stale");
    const parts = [`failed=${failed}`, `unverified=${unverified}`, `not_applicable=${notApplicable}`];
    if (stale) parts.push(`stale=${stale}`);
    return parts.join("  ") +
      (failed ? "" : "  Incomplete evidence or coverage does not establish a defect.");
  }

  function formatItem({ item, status, feedback, evidence }) {
    return [status, item, evidence?.length && `[${evidence.join(", ")}]`, feedback].filter(Boolean).join(" ");
  }
  function clear(agent, reason = "task_cleared") {
    const task = tasks.get(key(agent));
    if (task) {
      if (task.notice) clearNotice(task, reason);
      if (task.lastNoticeDelivered) {
        trace(task, "next_step", {
          diagnosticId: task.lastNoticeDelivered.diagnosticId,
          kind: task.lastNoticeDelivered.kind,
          reason: `abandoned:${reason}`,
        });
        task.lastNoticeDelivered = null;
      }
      trace(task, "task_cleared", { kind: "task", reason });
      task.cancelled = true;
    }
    tasks.delete(key(agent));
  }
  function compaction(session) {
    const task = tasks.get(session) || tasks.get(key(session));
    if (!task || task.cancelled || !experimentalMode(registration.config) || !task.requirements.length) return;
    const obligations = compactObligations(
      task.requirementSpecs?.length ? task.requirementSpecs : task.requirements,
      task.outcome,
    );
    if (!obligations.summary) return;
    trace(task, "compaction_restore", {
      diagnosticId: task.lastDiagnosticId, kind: "compaction",
      reason: `constraints=${obligations.constraints.length} open=${obligations.open.length}`,
      detail: obligations.summary,
    });
  }
  return {
    enabled, tools, begin, observe, finish, clear, compaction,
    flush: agent => Promise.allSettled(tasks.get(key(agent))?.pendingTraces || []),
    experimental: () => experimentalMode(registration.config),
    enforced: () => enforceExplicitMode(registration.config),
    isFailClosed: () => isFailClosed(),
    isExplicitEnforced: (agent) => {
      const task = tasks.get(key(agent));
      return isFailClosed() ||
        registration.expectRunContract === true ||
        task?.explicitBound === true ||
        Boolean(task?.pinnedTaskId) ||
        task?.bindFailed === true;
    },
    dispatch(exec) {
      const task = tasks.get(key(exec.agent));
      if (!task) return;
      const start = { task, revision: task.revision };
      starts.set(exec, start);
      if (!exec.name.startsWith("witness_") && !["run_check", "read_check_log", "job_output", "todo_write", "exit_plan_mode"].includes(exec.name)
          && workspaceWrite(exec.name, { command: commandOf(exec) })) {
        start.writerId = randomUUID();
        return emit(task, "writer_started", { writer_id: start.writerId, tool: exec.name });
      }
    },
    checkStarted(check_id, args, exec, resolvedInvocation) {
      const task = tasks.get(key(exec?.agent));
      if (!task || task.cancelled || !registration.controlToken) return;
      const workspace = workspaceOf();
      const invProgram = typeof resolvedInvocation?.program === "string" && resolvedInvocation.program
        ? resolvedInvocation.program
        : (typeof args?.program === "string" ? args.program : "");
      const invArgs = Array.isArray(resolvedInvocation?.args)
        ? resolvedInvocation.args.map(String)
        : (Array.isArray(args?.args) ? args.args.map(String) : []);
      const invWorkdir = typeof resolvedInvocation?.workdir === "string" && resolvedInvocation.workdir
        ? resolvedInvocation.workdir
        : (typeof args?.workdir === "string" && args.workdir ? args.workdir : workspace);
      let spec;
      try {
        spec = classifyCheckInvocation({ program: invProgram, args: invArgs, workdir: invWorkdir, workspace });
      } catch {
        spec = { may_mutate: true };
      }
      const meta = checkInvocationMetadata({ program: invProgram, args: invArgs, workdir: invWorkdir }, workspace);
      const argv = invProgram ? [invProgram, ...invArgs] : [];
      const sensitive = /(?:api[_-]?key|token|password|passwd|secret|authorization|cookie)\b/i;
      const pinValues = [invProgram, meta.cwd_rel ?? "", ...argv];
      const canPin = Boolean(invProgram)
        && argv.length > 0
        && argv.length <= 129
        && !invWorkdir.includes("\0")
        && !sensitive.test(invWorkdir)
        && Buffer.byteLength(invWorkdir) <= 1024
        && redactDiagnostic(invWorkdir).text === invWorkdir
        && pinValues.every(v => typeof v === "string" && !v.includes("\0") && !sensitive.test(v) && Buffer.byteLength(v) <= 512 && redactDiagnostic(v).text === v)
        && redactDiagnostic([...pinValues, invWorkdir].join(" ")).text === [...pinValues, invWorkdir].join(" ");
      task.openChecks = task.openChecks instanceof Set ? task.openChecks : new Set();
      task.openChecks.add(check_id);
      if (!canPin) {
        task.unpinnedChecks = task.unpinnedChecks instanceof Set ? task.unpinnedChecks : new Set();
        task.unpinnedChecks.add(check_id);
      }
      return emit(task, "check_started", {
        may_write: spec.may_mutate !== false,
        check_id,
        command: diagnosticText(invProgram || "", 256),
        workspace_root: workspace,
        ...(canPin ? {
          program: invProgram,
          argv,
          workdir: invWorkdir,
          ...(typeof meta.cwd_rel === "string" ? { cwd_rel: meta.cwd_rel } : {}),
        } : {}),
      });
    },
    checkAborted(check_id, value, exec) {
      const task = tasks.get(key(exec?.agent));
      if (!task || task.cancelled || !task.openChecks?.delete(check_id)) return;
      const statusRaw = typeof value?.status === "string" && value.status ? value.status : "infrastructure_error";
      const exitCode = Number.isInteger(value?.exit_code) ? value.exit_code : null;
      const rawTail = typeof value?.output_tail === "string" ? value.output_tail : "";
      const scrubbedTail = rawTail
        ? clipUtf8Tail(redactDiagnostic(rawTail).text, WIRE_LIMITS.outputTailBytes)
        : "";
      return emit(task, "check_finished", {
        check_id,
        status: statusRaw,
        check: {
          check_id,
          verifier_kind: typeof value?.verifier_kind === "string" ? value.verifier_kind : "unknown",
          verification_scope: "non_proof",
          proof_eligible: false,
          authorization: typeof value?.authorization === "string" ? value.authorization : "allowed",
          cleanup_incomplete: value?.cleanup_incomplete === true,
          exit_code: exitCode,
          freshness: "unknown",
        },
        output_tail: scrubbedTail,
      });
    },
    claim(session, message) {
      const task = tasks.get(session);
      if (task) task.claim = diagnosticText(messageText(message), 4000);
    },
    anchorState(agent) {
      const task = tasks.get(key(agent));
      if (!task || task.cancelled) return null;
      const activeEvidence = (task.evidence || []).filter(entry => entry && entry.status !== "stale");
      const selected = selectEvidence({ ...task, evidence: activeEvidence }, [], "context");
      const { confirmed, deadEnds } = classifyAnchorEvidence(selected);
      const specs = prioritizedRequirements(
        task.requirementSpecs?.length ? task.requirementSpecs : task.requirements || [],
        task.outcome,
      );
      const openChecks = (task.outcome?.items || [])
        .filter(item => item && !["verified", "pass", "not_applicable"].includes(String(item.status || "")))
        .slice(0, 6)
        .map(item => ({
          item: String(item.item ?? item.requirement ?? ""),
          status: String(item.status || "unverified"),
          feedback: String(item.feedback || ""),
        }));
      return {
        goal: String(task.goal || ""),
        partial: task.partial === true,
        requirements: specs.map(spec => ({
          id: String(spec.id || ""),
          kind: String(spec.kind || ""),
          text: String(spec.text || ""),
        })).slice(0, 8),
        plan: String(task.plan || ""),
        workerPlan: String(task.workerPlan || ""),
        planStatus: String(task.planStatus || ""),
        outcome: task.outcome ? {
          status: String(task.outcome.status || ""),
          items: (task.outcome.items || []).map(item => ({
            requirement_id: item.requirement_id,
            status: item.status,
          })),
        } : null,
        confirmed: confirmed.slice(0, 6).map(entry => ({
          tool: String(entry.tool || ""),
          text: entry.tool === "run_check" ? String(entry.text || "").split("\n", 1)[0] : String(entry.text || ""),
          status: String(entry.status || "verified"),
        })),
        deadEnds: deadEnds.slice(0, 6).map(entry => ({
          tool: String(entry.tool || ""),
          text: entry.tool === "run_check" ? String(entry.text || "").split("\n", 1)[0] : String(entry.text || ""),
          status: String(entry.status || "unverified"),
        })),
        openChecks,
        goals: task.lastFullGoals || null,
      };
    },
    goalsRequestContext(subject) {
      const task = tasks.get(key(subject));
      if (!task || task.cancelled) return null;
      const taskId = taskIdentity(task);
      return { taskRef: task, taskId, headers: task.headers || null };
    },
    taskIdOf(agent) {
      const task = tasks.get(key(agent));
      if (!task || task.cancelled) return "";
      return taskIdentity(task);
    },
    cacheGoals(agent, snapshot, expected = {}) {
      const task = tasks.get(key(agent));
      if (!task || task.cancelled || !snapshot || snapshot.delta === true) return;
      if (expected.taskRef && task !== expected.taskRef) return;
      if (expected.taskId && task.taskId && task.taskId !== expected.taskId) return;
      const respTaskId = typeof expected.responseTaskId === "string"
        ? expected.responseTaskId
        : (typeof snapshot.task_id === "string" ? snapshot.task_id : "");
      if (respTaskId && task.taskId && respTaskId !== task.taskId) return;
      task.lastFullGoals = snapshot;
    },
    shadowGoals(agent) {
      const task = tasks.get(key(agent));
      if (!task || task.cancelled || !registration.base) return;
      const headers = { ...(task.headers || {}), "x-witness-contract-role": "worker" };
      const taskId = taskIdentity(task);
      postJsonResult(registration.base, "/witness/goals", { task_id: taskId, full: false }, 500, headers)
        .then((res) => {
          if (!res.ok || !res.data || task.cancelled || tasks.get(key(agent)) !== task) return;
          if (res.data.task_id && res.data.task_id !== taskId) return;
          if (!res.data.delta) task.lastFullGoals = res.data;
          trace(task, "shadow_goals", {
            diagnosticId: task.lastDiagnosticId, kind: "shadow_goals", trigger: "turn_stopping",
            reason: String(res.data.status || "incomplete"),
            detail: `contract_rev=${res.data.contract_revision ?? 0} proof=${res.data.proof_status || "-"} unresolved=${Array.isArray(res.data.remaining) ? res.data.remaining.length : -1}`,
          });
        })
        .catch(() => {});
    },
    control(agent, command) {
      if (!agent) return;
      if (command === "status") return;
      const scope = key(agent);
      const headers = scopeHeadersFromAgent(agent);
      const persistent = !!process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
      unreadable.delete(scope);
      if (command === "off" || command === "reset") {
        clear(agent, command === "off" ? "command_off" : "command_reset");
        skipRestore.add(scope);
      }
      if (command === "off") {
        off.add(scope);
        return !persistent || (!!headers && saveDiagnostic({ headers, off: true }));
      }
      const wasOff = off.delete(scope);
      if (!persistent) return;
      if (command === "reset" || wasOff) {
        skipRestore.add(scope);
        return !!headers && removeDiagnostic(headers);
      }
      if (!headers || !enableDiagnostic(headers)) {
        skipRestore.add(scope);
        return false;
      }
    },
    inject(agent, decision, turn) {
      const task = current(agent);
      if (!task) return decision;
      return Promise.resolve(decision).then((step) => {
        const userText = (step?.messages || [])
          .filter((message) => message?.source?.kind === "user")
          .map(messageText).join("\n");
        const finishInject = () => {
          if (step?.kind === "enter" && task.lastNoticeDelivered) {
            trace(task, "next_step", {
              diagnosticId: task.lastNoticeDelivered.diagnosticId,
              kind: task.lastNoticeDelivered.kind,
              reason: "after_notice",
              detail: `step=${step.step ?? "?"} turn=${turn ?? "?"}`,
            });
            task.lastNoticeDelivered = null;
          }
          if (step?.kind !== "enter" || task.cancelled) return step;
          const extra = [];
          if (task.notice && !task.finished) {
            const note = userNotice(task.notice);
            const meta = task.noticeMeta || {};
            const delivered = {
              diagnosticId: meta.diagnosticId || task.lastDiagnosticId,
              kind: meta.kind || "notice",
            };
            trace(task, "notice_delivered", {
              diagnosticId: delivered.diagnosticId, kind: delivered.kind,
              reason: "pre_step", detail: `step=${step.step ?? "?"} turn=${turn ?? "?"}`,
            });
            task.lastNoticeDelivered = delivered;
            task.notice = null;
            task.noticeMeta = null;
            extra.push(note);
          }
          if (extra.length === 0) return step;
          return { ...step, messages: [...step.messages, ...extra] };
        };
        const explicitResume = isExplicitTurnTask(task) &&
          !task.runMismatch &&
          !(registration.expectRunContract && !task.pinnedTaskId);
        if (step?.kind === "enter" && task.restored &&
            (task.turn === turn || explicitResume) &&
            !task.cancelled && isContinuation(userText)) {
          const outcome = resume(task, turn);
          if (outcome && typeof outcome.then === "function") {
            return outcome.then((res) => res?.blocked === true
              ? { kind: "reject", reason: res.reason || "witness_turn_registration_failed" }
              : finishInject());
          }
        }
        return finishInject();
      });
    },
    status(agent) {
      const task = current(agent);
      if (!task && unreadable.has(key(agent))) {
        return ["automatic=paused  Cannot read diagnostic checkpoint. Use /witness on or /witness reset to resume."];
      }
      if (!task) return enabled(registration.config) ? [off.has(key(agent)) ? "automatic=off" : "automatic=idle"] : [];
      const outcome = task.outcome?.status || (task.phase === "unavailable" ? "unavailable" : "pending");
      return [
        `automatic=${task.phase}  triage=${task.classification || "pending"}  requirements=${task.requirements.length}`,
        `plan=${task.planStatus || "pending"}  course=${task.course || "idle"}  evidence=${(task.evidence || []).filter(entry => entry?.status !== "stale").length}`,
        `acceptance=${outcome}  diagnostic=${task.lastDiagnosticId || "-"}`,
        acceptanceCounts(task.outcome),
        task.saveFailed && "checkpoint unavailable",
        (task.unknownWriter || Array.from(task.jobs.values()).some((job) => job.mayWrite)) &&
          "Unresolved background writer. Current observations cannot certify completion.",
        task.limitation && `limitation=${task.limitation}`,
        task.continuations > 0 && `continuations=${task.continuations}/1`,
        task.historicalCount && `historical evidence=${task.historicalCount} (requires recheck)`,
        task.historicalOutcome && `historical acceptance=${task.historicalOutcome.status}`,
        acceptanceCounts(task.historicalOutcome),
        diagnosticText((task.historicalOutcome?.items || []).map(formatItem).join("\n"), 1000),
        diagnosticText([task.outcome?.summary, ...(task.outcome?.items || []).map(formatItem)].join("\n"), 3000),
      ].filter(Boolean);
    },
  };
}

/** Compact usage counters from a DSH assistant or compaction summary event. */
function compactionUsage(usage) {
  if (!usage || typeof usage !== "object") return null;
  const number = (...keys) => {
    for (const key of keys) {
      if (typeof usage[key] === "number" && Number.isFinite(usage[key])) return usage[key];
    }
    return null;
  };
  const input = number("inputTokens", "input_tokens");
  const cacheRead = number("cacheReadTokens", "cache_read_tokens");
  const cacheWrite = number("cacheWriteTokens", "cache_write_tokens");
  const output = number("outputTokens", "output_tokens");
  const total = number("totalTokens", "total_tokens");
  if (input === null && cacheRead === null && cacheWrite === null && output === null && total === null) return null;
  const prompt = (input ?? 0) + (cacheRead ?? 0) + (cacheWrite ?? 0);
  return { input, cacheRead, cacheWrite, output, total, prompt };
}

function compactionSummaryChars(summary) {
  if (!Array.isArray(summary)) return 0;
  let chars = 0;
  for (const block of summary) {
    if (typeof block === "string") chars += block.length;
    else if (block && block.type === "text" && typeof block.text === "string") chars += block.text.length;
  }
  return chars;
}

function compactionEventBlocks(event) {
  const data = event?.data || {};
  const content = event?.type === "user/message"
    ? data.content
    : event?.type === "assistant/message" || event?.type === "tool/result"
      ? data.message?.content ?? data.content
      : undefined;
  return Array.isArray(content) ? content : [];
}

function compactionSurfaceImages(session) {
  try {
    const nodes = session?.surface?.nodes;
    if (!Array.isArray(nodes) || typeof session?.eventAt !== "function") return null;
    let images = 0;
    for (const seq of nodes) {
      const event = session.eventAt(seq);
      if (!event || typeof event.then === "function") continue;
      for (const block of compactionEventBlocks(event)) {
        if (block && block.type === "image") images += 1;
      }
    }
    return images;
  } catch {
    return null;
  }
}

function compactionNumber(value, fallback = 0) {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function compactionKey(value) {
  return createHash("sha256").update(String(value || "")).digest("hex").slice(0, 16);
}

function compactionPlanLines(raw, maxBytes, maxItems = 4) {
  if (!raw) return "";
  let items = Array.isArray(raw) ? raw : null;
  if (!items && typeof raw === "string" && raw.trim().startsWith("[")) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) items = parsed;
    } catch {
      // Treat a non-JSON plan as free-form text below.
    }
  }
  if (items) {
    const lines = [];
    for (const item of items.slice(0, maxItems * 2)) {
      const text = typeof item === "string" ? item : item?.content ?? item?.title ?? item?.text ?? item?.task ?? "";
      const status = typeof item === "object" && item ? item.status ?? item.state ?? "" : "";
      if (!String(text || "").trim()) continue;
      const cleanText = diagnosticText(String(text).replace(/\s+/g, " ").trim(), 120);
      const cleanStatus = status ? `[${diagnosticText(String(status), 24)}] ` : "";
      lines.push(`- ${cleanStatus}${cleanText}`);
      if (lines.length >= maxItems) break;
    }
    if (lines.length) return clipUtf8(lines.join("\n"), maxBytes);
  }
  return diagnosticText(String(raw || "").replace(/\r/g, "").trim(), maxBytes);
}

/** Put active critical obligations ahead of ordinary requirements. */
function prioritizedRequirements(raw, verdict = null) {
  const normalized = normalizeRequirements(raw);
  if (!normalized.length) return [];
  const obligations = compactObligations(normalized, verdict);
  const critical = [...obligations.constraints, ...obligations.open];
  const criticalIds = new Set(critical.map(item => item.id));
  return [...critical, ...normalized.filter(spec => !criticalIds.has(spec.id))];
}

/**
 * Build the post-compaction anchor from the active diagnostics task (when
 * present) and the bridge's independent per-session observations.
 */
export function buildCompactionAnchor({ compactionId = "", task = null, local = null, goals = null } = {}) {
  const clean = (value, bytes) => diagnosticText(String(value ?? ""), bytes);
  const flat = (value, bytes) => clean(String(value ?? "").replace(/\s+/g, " ").trim(), bytes);
  const goal = flat(task?.goal || local?.goal || "", 420);
  const goalShort = flat(task?.goal || local?.goal || "", 130);
  const partial = task?.partial === true || local?.partial === true;
  const requirements = prioritizedRequirements(
    Array.isArray(task?.requirements) ? task.requirements : [],
    task?.outcome || null,
  );
  const requirementLines = [];
  for (const requirement of requirements.slice(0, 4)) {
    if (typeof requirement === "string") {
      const text = flat(requirement, 145);
      if (text) requirementLines.push(`- ${text}`);
      continue;
    }
    if (!requirement || typeof requirement !== "object") continue;
    const text = flat(requirement.text || requirement.requirement || requirement.description || "", 115);
    if (!text) continue;
    const id = requirement.id ? `${flat(requirement.id, 24)}: ` : "";
    const kind = requirement.kind ? ` (${flat(requirement.kind, 24)})` : "";
    requirementLines.push(`- ${id}${text}${kind}`);
  }
  if (requirementLines.length === 0 && goalShort) {
    requirementLines.push(`- Complete the current goal: ${goalShort}`);
  }
  const planRaw = task?.workerPlan || task?.plan || local?.plan || "";
  const plan = compactionPlanLines(planRaw, 420, 4);
  const planLines = plan
    ? plan.split(/\r?\n/).slice(0, 4).map(line => {
      const clipped = clipUtf8(line, 120);
      return /^\s*(?:[-*]|\d+[.)])\s/.test(clipped) ? clipped : `- ${clipped}`;
    })
    : [];
  const taskConfirmed = Array.isArray(task?.confirmed) && task.confirmed.length ? task.confirmed : null;
  const localConfirmed = Array.isArray(local?.evidence) ? local.evidence : [];
  const evidenceRank = { check: 0, change: 1, observation: 2 };
  const confirmedSource = taskConfirmed
    ? taskConfirmed.slice(0, 4)
    : [...localConfirmed].reverse()
      .sort((left, right) => (evidenceRank[left?.kind] ?? 2) - (evidenceRank[right?.kind] ?? 2))
      .slice(0, 4);
  const confirmedLines = confirmedSource.map(entry => {
    const text = flat(entry?.text || "", 170);
    if (!text) return "";
    const tool = flat(entry?.tool || entry?.kind || "evidence", 30);
    const kind = entry?.kind && !["check", "change", "observation"].includes(entry.kind)
      ? `[${flat(entry.kind, 18)}] ` : entry?.kind === "change" ? "[change] " : "";
    return `- ${kind}[${tool}] ${text}`;
  }).filter(Boolean);
  const taskDeadEnds = Array.isArray(task?.deadEnds) && task.deadEnds.length ? task.deadEnds : null;
  const localDeadEnds = Array.isArray(local?.failures) ? local.failures : [];
  const deadRank = { failed_check: 0, failure: 1 };
  const deadSource = taskDeadEnds
    ? taskDeadEnds.slice(0, 3)
    : [...localDeadEnds].reverse()
      .sort((left, right) => (deadRank[left?.kind] ?? 1) - (deadRank[right?.kind] ?? 1))
      .slice(0, 3);
  const deadLines = deadSource.map(entry => {
    const text = flat(entry?.text || "", 160);
    if (!text) return "";
    const tool = flat(entry?.tool || "tool", 30);
    const status = entry?.kind === "failed_check" ? "[failed check] " : "";
    return `- ${status}[${tool}] ${text}`;
  }).filter(Boolean);
  const openLines = (Array.isArray(task?.openChecks) ? task.openChecks : []).slice(0, 2).map(item => {
    if (!item) return "";
    const status = flat(item.status || "unverified", 24);
    const label = flat(item.item || "", 90);
    const feedback = flat(item.feedback || "", 60);
    if (!label) return "";
    return `- ${status}: ${label}${feedback ? ` — ${feedback}` : ""}`;
  }).filter(Boolean);
  const fullGoals = goals && goals.delta !== true ? goals : (task?.goals && task.goals.delta !== true ? task.goals : null);
  const rawRemaining = (Array.isArray(fullGoals?.remaining) ? fullGoals.remaining : []).map((g) => {
    const id = flat(g?.id || "", 48);
    const reason = flat(g?.reason || "unresolved", 36);
    const inv = g?.invalidated_by ? ` invalidated_by=${flat(g.invalidated_by, 32)}` : "";
    return id ? `- [${g?.blocking ? "blocking" : "report"}] ${id}: ${reason}${inv}` : "";
  }).filter(Boolean);
  const goalRemainingLines = rawRemaining.length > 10
    ? [...rawRemaining.slice(0, 10), `- (+${rawRemaining.length - 10} more open obligations)`]
    : rawRemaining;
  const rawAssumptions = (Array.isArray(fullGoals?.assumptions) ? fullGoals.assumptions : []).map((a) => {
    const id = flat(a?.id || "", 36);
    const claim = flat(a?.claim || "", 90);
    const affects = Array.isArray(a?.affects_obligations) && a.affects_obligations.length
      ? ` affects=${flat(a.affects_obligations.join(","), 64)}` : "";
    return id || claim ? `- ${id}: ${claim}${affects}` : "";
  }).filter(Boolean);
  const goalAssumptionLines = rawAssumptions.length > 5
    ? [...rawAssumptions.slice(0, 5), `- (+${rawAssumptions.length - 5} more active assumptions)`]
    : rawAssumptions;
  const lines = [
    `[witness] Post-compaction anchor (compaction ${flat(compactionId || "unknown", 80)}). The summary above is background; resume from the current workspace, re-read files before editing, and do not repeat dead ends without new evidence.`,
    `Goal${partial ? " (partial)" : ""}: ${goal || "(not captured)"}`,
    "Obligations:",
    ...(requirementLines.length ? requirementLines : ["- (none recorded)"]),
    ...(goalRemainingLines.length ? [`Open obligations (full snapshot rev=${fullGoals.contract_revision ?? 0}):`, ...goalRemainingLines] : []),
    ...(goalAssumptionLines.length ? ["Active assumptions:", ...goalAssumptionLines] : []),
    "Plan:",
    ...(planLines.length ? planLines : ["- (none recorded)"]),
    "Confirmed evidence (current workspace):",
    ...(confirmedLines.length ? confirmedLines : ["- (none recorded; re-check before claiming completion)"]),
    "Dead ends / do not repeat without new evidence:",
    ...(deadLines.length ? deadLines : ["- (none recorded)"]),
    "Open checks:",
    ...(openLines.length ? openLines : ["- (none recorded)"]),
  ];
  if (rawRemaining.length > 10 || rawAssumptions.length > 5) lines.push("[goals truncated]");
  let text = lines.join("\n");
  if (Buffer.byteLength(text, "utf8") > 3500) {
    const marker = "\n[anchor truncated]";
    text = clipUtf8(text, 3500 - Buffer.byteLength(marker, "utf8")) + marker;
  }
  return {
    text,
    counts: {
      obligations: requirementLines.length,
      confirmed: confirmedLines.length,
      deadEnds: deadLines.length,
      openChecks: openLines.length,
      goalChars: Buffer.byteLength(goal, "utf8"),
      planChars: Buffer.byteLength(plan, "utf8"),
      bytes: Buffer.byteLength(text, "utf8"),
    },
  };
}

function compactionAnchorNotice(text) {
  const raw = String(text || "").trim();
  const flat = raw.replace(/\s+/g, " ");
  const summary = flat.length > 117 ? `${flat.slice(0, 117)}...` : flat;
  return Object.freeze({
    id: randomUUID(),
    role: "user",
    content: Object.freeze([{ type: "text", text: raw }]),
    source: Object.freeze({ kind: "witness-bridge", form: "compaction-anchor", summary }),
  });
}

/**
 * Per-session compaction lifecycle, post-compaction anchor queue and local
 * telemetry. Independent of automatic diagnostics so it also covers staged
 * and headless sessions.
 */
function createCompactionRuntime(registration, controlToken, diagnostics) {
  const states = new WeakMap();
  const MAX_TELEMETRY = 32;
  const MAX_EVIDENCE = 8;
  const MAX_FAILURES = 6;

  function sessionOf(subject) {
    return subject?.session && typeof subject.session === "object" ? subject.session : subject;
  }

  function stateFor(subject) {
    const session = sessionOf(subject);
    if (!session || typeof session !== "object") return null;
    let state = states.get(session);
    if (!state) {
      state = {
        goal: "",
        partial: false,
        plan: "",
        evidence: [],
        failures: [],
        active: null,
        pruneBurst: { count: 0, tokens: 0, firstSeq: null, lastSeq: null },
        pendingAnchor: null,
        pendingUsage: null,
        offloads: 0,
        telemetry: [],
      };
      states.set(session, state);
    }
    return state;
  }

  function metadata() {
    const meta = { ...(registration.metadata || {}) };
    const flags = registration.config || {};
    if (typeof flags.workflow_mode === "string") meta.workflow_mode = diagnostics.experimental() ? "experimental-review" : flags.workflow_mode;
    meta.automatic_diagnostics = flags.automatic_diagnostics === true;
    if (typeof flags.mode === "string") meta.mode = flags.mode;
    if (typeof flags.proxy_version === "string") meta.proxy_version = flags.proxy_version;
    if (typeof flags.proxy_revision === "string") meta.proxy_revision = flags.proxy_revision;
    return meta;
  }

  function telemetryHeaders(subject) {
    let headers = null;
    if (subject?.session && typeof subject.session === "object") {
      headers = scopeHeadersFromAgent(subject);
    } else if (subject && typeof subject === "object" && typeof subject.id === "string" && subject.id) {
      headers = scopeHeaderMap(subject.id, subject.id);
    }
    if (!headers || !headers["x-witness-session"] || !headers["x-witness-agent"]) return null;
    if (controlToken) headers["x-witness-control-token"] = controlToken;
    return headers;
  }

  function emit(subject, state, event, options = {}) {
    const reason = clipUtf8(diagnosticText(String(options.reason || ""), 512), 512);
    const detail = clipUtf8(diagnosticText(String(options.detail || ""), 500), 500);
    const record = {
      ...(options.fields || {}),
      event,
      at: Date.now(),
      reason,
      detail,
    };
    if (state) {
      state.telemetry.push(record);
      if (state.telemetry.length > MAX_TELEMETRY) state.telemetry.shift();
    }
    if (!process.env.DSH_WITNESS_DIAGNOSTIC_DIR || !registration.base) return record;
    const headers = telemetryHeaders(subject);
    if (!headers) return record;
    const payload = {
      diagnostic_id: "compaction",
      event,
      kind: "compaction",
      trigger: clipUtf8(diagnosticText(String(options.trigger || "compaction"), 128), 128),
      reason,
      detail,
      metadata: metadata(),
    };
    void postJson(registration.base, "/witness/diagnostic-event", payload, 1000, headers).catch(() => {});
    return record;
  }

  function recordGoal(subject, text) {
    const state = stateFor(subject);
    const clean = diagnosticText(String(text || "").replace(/\s+/g, " ").trim(), 1200);
    if (state && clean) state.goal = clean;
  }

  function addEvidence(state, entry) {
    const fingerprint = compactionKey(`${entry.kind}\0${entry.tool}\0${entry.text}`);
    state.evidence = state.evidence.filter(item => item.fingerprint !== fingerprint);
    state.evidence.push({ ...entry, fingerprint });
    if (state.evidence.length > MAX_EVIDENCE) state.evidence.shift();
  }

  function addFailure(state, entry) {
    const fingerprint = compactionKey(`${entry.kind}\0${entry.tool}\0${entry.text}`);
    state.failures = state.failures.filter(item => item.fingerprint !== fingerprint);
    state.failures.push({ ...entry, fingerprint });
    if (state.failures.length > MAX_FAILURES) state.failures.shift();
  }

  function observeTool(exec, result, body, stale = false) {
    if (!exec?.agent || !body) return;
    const toolName = String(body.tool || exec.name || "").toLowerCase();
    if (toolName.startsWith("witness_")) return;
    const state = stateFor(exec.agent);
    if (!state) return;
    const args = argsOf(exec);
    if (toolName === "todo_write" || toolName === "exit_plan_mode") {
      if (result?.isError !== true) {
        const raw = args.plan || JSON.stringify(args.todos);
        if (raw) state.plan = diagnosticText(raw, 2000);
      }
      return;
    }
    if (resultErrorCode(result) === "ABORTED_BEFORE_DISPATCH") return;
    if (isCheckLogTool(toolName)) return;
    if (isCheckTool(toolName)) {
      const value = result?.value;
      if (!value || typeof value !== "object") return;
      const invocation = checkInvocationFromResult(exec, value);
      let classification = null;
      try {
        classification = classifyCheckInvocation({
          program: invocation.program,
          args: invocation.args,
          workdir: invocation.workdir,
          workspace: workspaceOf(),
        });
      } catch {
        classification = null;
      }
      const statusRaw = typeof value.status === "string" ? value.status : "";
      const authorization = typeof value.authorization === "string" ? value.authorization : "";
      const effectiveEligible = classification?.proof_eligible === true &&
        value.proof_eligible === true;
      const preLaunch = isPreLaunchCheckStatus(
        statusRaw,
        value.process_spawned,
        value.cleanup_incomplete,
      );
      const cleanupIncomplete = value.cleanup_incomplete === true;
      const postSpawnUncertain = cleanupIncomplete ||
        ((statusRaw === "cancelled" || statusRaw === "infrastructure_error") &&
          value.process_spawned === true);
      const mutating = postSpawnUncertain ||
        (!preLaunch && authorization === "allowed" &&
          classification?.may_mutate !== false);
      // Even a stale mutating result may have changed the workspace, so clear
      // evidence before returning. It still must not add proof or dead ends.
      const checkId = typeof value.check_id === "string" && value.check_id ? value.check_id : "";
      if (checkId) {
        state.seenCheckIds = Array.isArray(state.seenCheckIds) ? state.seenCheckIds : [];
        if (state.seenCheckIds.includes(checkId)) return;
        state.seenCheckIds.push(checkId);
        if (state.seenCheckIds.length > 512) state.seenCheckIds.shift();
      }
      if (mutating) state.evidence = [];
      if (stale) return;
      const seq = typeof value.check_seq === "number" && Number.isFinite(value.check_seq)
        ? value.check_seq : null;
      const previousLastCheck = typeof state.lastCheckSeq === "number" ? state.lastCheckSeq : null;
      if (seq !== null) {
        state.lastCheckSeq = previousLastCheck === null ? seq : Math.max(previousLastCheck, seq);
      }
      const outOfOrder = seq !== null && (
        (previousLastCheck !== null && seq < previousLastCheck) ||
        (typeof state.lastFailedCheckSeq === "number" && seq < state.lastFailedCheckSeq));
      const label = diagnosticText(
        normalizedCheckInvocation(value.normalized_invocation, invocation), 380);
      const nonzeroExit = statusRaw === "passed" &&
        typeof value.exit_code === "number" && value.exit_code !== 0;
      if (["failed", "signaled", "timeout"].includes(statusRaw) || nonzeroExit) {
        if (outOfOrder) return;
        if (seq !== null) {
          state.lastFailedCheckSeq = typeof state.lastFailedCheckSeq === "number"
            ? Math.max(state.lastFailedCheckSeq, seq) : seq;
        }
        const exit = typeof value.exit_code === "number" ? ` exit ${value.exit_code}` : "";
        state.evidence = state.evidence.filter((item) =>
          !(item?.kind === "check" && item?.tool === "run_check" &&
            String(item?.text || "").startsWith(`${label} [`)));
        addFailure(state, {
          kind: "failed_check",
          tool: "run_check",
          label,
          text: diagnosticText(`${label} [${nonzeroExit ? "failed" : statusRaw}${exit}]`, 420),
        });
        return;
      }
      const passed = value.freshness === "fresh" && statusRaw === "passed" &&
        value.exit_code === 0 && !value.signal && effectiveEligible &&
        value.cleanup_incomplete !== true && value.zero_tests !== true &&
        authorization === "allowed" && !mutating;
      if (!passed) return;
      // An older passing result arriving after a newer failure must not erase
      // the newer failed check.
      if (outOfOrder) return;
      state.failures = state.failures.filter((item) => item?.label !== label);
      addEvidence(state, {
        kind: "check",
        tool: "run_check",
        text: diagnosticText(`${label} [exit 0]`, 380),
      });
      return;
    }
    // A result produced before a later mutation observed the old workspace;
    // it must neither add proof nor erase a dead end.
    if (stale) {
      if (workspaceWrite(body.tool, body)) state.evidence = [];
      return;
    }
    const failed = result?.isError === true ||
      (typeof body.exit_code === "number" && body.exit_code !== 0);
    // A background launch has no exit status yet; it neither proves the
    // command nor invalidates current evidence until job_output completes.
    if (!failed && isShell(body.tool) && body.exit_code === null) return;
    const verifier = isShell(body.tool) && verificationKind(body.command, body.exit_code) !== null;
    const write = workspaceWrite(body.tool, body);
    if (write) {
      state.evidence = [];
    }
    const excerpt = diagnosticText(String(body.output_tail || "").replace(/\s+/g, " ").trim(), 220);
    const code = typeof body.exit_code === "number" ? ` [exit ${body.exit_code}]` : "";
    const operands = fsOperands(exec).join(" ");
    const label = body.command || operands || body.tool || toolName;
    const failureLabel = diagnosticText(label, 380);
    if (failed) {
      const kind = verifier ? "failed_check" : "failure";
      addFailure(state, {
        kind,
        tool: body.tool || toolName,
        label: failureLabel,
        text: diagnosticText(`${label}${code}${excerpt ? ` :: ${excerpt}` : ""}`, 420),
      });
      return;
    }
    if (verifier) {
      state.failures = state.failures.filter(item => {
        if (item?.label) return item.label !== failureLabel;
        return !String(item?.text || "").startsWith(failureLabel);
      });
    }
    if (write) {
      addEvidence(state, {
        kind: "change",
        tool: body.tool || toolName,
        text: diagnosticText(`changed ${operands || body.command || body.tool || toolName}`, 380),
      });
      if (isShell(body.tool) && body.exit_code === 0) {
        for (const command of mixedChecks(body.command)?.tail || []) {
          addEvidence(state, { kind: "check", tool: body.tool, text: diagnosticText(`${command} [exit 0]`, 380) });
        }
      }
      return;
    }
    if (verifier) {
      addEvidence(state, {
        kind: "check",
        tool: body.tool || toolName,
        text: diagnosticText(`${label} [exit 0]${excerpt ? ` — ${excerpt}` : ""}`, 380),
      });
      return;
    }
    if ((isFsOrSearchTool(body.tool) && !EDIT_TOOLS.has(toolName)) ||
        toolName === "web_fetch" || toolName === "read_image") {
      const target = operands || label;
      if (target) {
        addEvidence(state, {
          kind: "observation",
          tool: body.tool || toolName,
          text: diagnosticText(`${toolName} ${target}`, 260),
        });
      }
    }
  }

  function resetPruneBurst(state) {
    state.pruneBurst = { count: 0, tokens: 0, firstSeq: null, lastSeq: null };
  }

  function flushPruneOnly(subject, state, triggerReason = "next_event") {
    const burst = state.pruneBurst;
    if (!burst || burst.count <= 0) return;
    resetPruneBurst(state);
    const tokens = Math.round(burst.tokens);
    const detail = `prunes=${burst.count} shadowed_tokens=${tokens} first_seq=${burst.firstSeq ?? "-"} last_seq=${burst.lastSeq ?? "-"} offloads=${state.offloads}`;
    emit(subject, state, "compaction_prune_only", {
      trigger: "session_event",
      reason: `prunes=${burst.count} shadowed_tokens=${tokens}`,
      detail,
      fields: {
        reason: triggerReason,
        pruneCount: burst.count,
        pruneTokens: tokens,
        firstSeq: burst.firstSeq,
        lastSeq: burst.lastSeq,
        offloads: state.offloads,
      },
    });
  }

  function queueAnchor(session, state, { compactionId, endSeq, summary }) {
    const task = diagnostics?.anchorState ? diagnostics.anchorState(session) : null;
    if (!task && !state.goal && !state.plan && !state.evidence.length && !state.failures.length) return;
    if (state.pendingAnchor) {
      const previous = state.pendingAnchor;
      emit(session, state, "compaction_anchor", {
        trigger: "session_event",
        reason: `overwritten pending=${clipUtf8(previous.compactionId, 80)}`,
        detail: `delivered=0 overwritten=1 compaction_id=${clipUtf8(previous.compactionId, 80)} superseded_by=${clipUtf8(compactionId, 80)}`,
        fields: {
          compactionId: previous.compactionId,
          delivered: false,
          reason: "overwritten",
          bytes: previous.bytes,
          counts: previous.counts,
        },
      });
    }
    const { text, counts } = buildCompactionAnchor({ compactionId, task, local: state, goals: task?.goals || null });
    const bytes = Buffer.byteLength(text, "utf8");
    const pending = {
      compactionId,
      endSeq,
      taskSnapshot: task,
      text,
      bytes,
      counts: { ...counts, bytes },
      queuedAt: Date.now(),
      goalsPromise: null,
    };
    if (registration.base) {
      const reqCtx = diagnostics?.goalsRequestContext?.(session);
      const headers = { ...(reqCtx?.headers || scopeHeadersFromAgent(session) || {}), "x-witness-contract-role": "worker" };
      if (controlToken) headers["x-witness-control-token"] = controlToken;
      const payload = { full: true };
      const taskId = reqCtx?.taskId || "";
      if (taskId) payload.task_id = taskId;
      pending.goalsPromise = postJsonResult(registration.base, "/witness/goals", payload, 500, headers)
        .then((res) => {
          if (!res.ok || !res.data || res.data.delta === true) return null;
          if (taskId && res.data.task_id && res.data.task_id !== taskId) return null;
          diagnostics?.cacheGoals?.(session, res.data, {
            taskRef: reqCtx?.taskRef,
            taskId,
            responseTaskId: typeof res.data.task_id === "string" ? res.data.task_id : "",
          });
          return res.data;
        })
        .catch(() => null);
    }
    state.pendingAnchor = pending;
  }

  function observeEvent(session, event) {
    if (!session || typeof session !== "object" || !event || typeof event !== "object") return;
    const state = stateFor(session);
    if (!state) return;
    const type = event.type;
    const data = event.data || {};
    if (type === "user/message") {
      if (data.source?.kind === "user") recordGoal(session, messageText({ content: data.content }));
      if (!state.active) flushPruneOnly(session, state, "user_message");
      return;
    }
    if (type === "assistant/message") {
      if (!state.active) flushPruneOnly(session, state, "assistant_message");
      if (state.pendingUsage) {
        const pending = state.pendingUsage;
        state.pendingUsage = null;
        const usage = compactionUsage(data.usage);
        if (usage) {
          emit(session, state, "compaction_usage", {
            trigger: "session_event",
            reason: `compaction=${clipUtf8(pending.compactionId, 80)} prompt_tokens=${usage.prompt} output_tokens=${usage.output ?? 0}`,
            detail: `compaction_id=${clipUtf8(pending.compactionId, 80)} prompt_tokens=${usage.prompt} input_tokens=${usage.input ?? "-"} cache_read_tokens=${usage.cacheRead ?? "-"} cache_write_tokens=${usage.cacheWrite ?? "-"} output_tokens=${usage.output ?? "-"} total_tokens=${usage.total ?? "-"}`,
            fields: {
              compactionId: pending.compactionId,
              promptTokens: usage.prompt,
              inputTokens: usage.input,
              cacheReadTokens: usage.cacheRead,
              cacheWriteTokens: usage.cacheWrite,
              outputTokens: usage.output,
              totalTokens: usage.total,
            },
          });
        }
      }
      return;
    }
    if (type === "todo/write") {
      if (!state.active) flushPruneOnly(session, state, "todo_write");
      if (Array.isArray(data.todos)) state.plan = diagnosticText(JSON.stringify(data.todos), 2000);
      return;
    }
    if (type === "tool/result") return;
    if (type === "compaction/prune") {
      const tokens = compactionNumber(data.shadowedTokenCount);
      const seq = typeof event.seq === "number" ? event.seq : null;
      if (state.active) {
        state.active.pruneCount += 1;
        state.active.pruneTokens += tokens;
        return;
      }
      const burst = state.pruneBurst;
      burst.count += 1;
      burst.tokens += tokens;
      if (burst.firstSeq === null) burst.firstSeq = seq;
      burst.lastSeq = seq;
      return;
    }
    if (type === "compaction/start") {
      const burst = state.pruneBurst;
      state.active = {
        compactionId: String(data.compactionId || ""),
        sourceCommandId: data.sourceCommandId ? String(data.sourceCommandId) : "",
        startSeq: typeof event.seq === "number" ? event.seq : null,
        pruneCount: burst.count,
        pruneTokens: burst.tokens,
        summary: null,
      };
      resetPruneBurst(state);
      return;
    }
    if (type === "compaction/summary") {
      if (!state.active) {
        const burst = state.pruneBurst;
        state.active = {
          compactionId: String(data.compactionId || ""),
          sourceCommandId: data.sourceCommandId ? String(data.sourceCommandId) : "",
          startSeq: null,
          pruneCount: burst.count,
          pruneTokens: burst.tokens,
          summary: null,
        };
        resetPruneBurst(state);
      }
      state.active.summary = {
        compactionId: String(data.compactionId || state.active.compactionId || ""),
        summarySeq: typeof event.seq === "number" ? event.seq : null,
        summaryChars: compactionSummaryChars(data.summary),
        summaryBlocks: Array.isArray(data.summary) ? data.summary.length : 0,
        shadowedTokens: compactionNumber(data.shadowedTokenCount),
        shadowedNodes: Array.isArray(data.shadowedSeqs) ? data.shadowedSeqs.length : 0,
        rangeStart: data.shadowedRange?.start ?? null,
        rangeEnd: data.shadowedRange?.end ?? null,
        provider: typeof data.provider === "string" ? clipUtf8(data.provider, 80) : "",
        model: typeof data.model === "string" ? clipUtf8(data.model, 120) : "",
        maxTokens: typeof data.maxTokens === "number" ? data.maxTokens : null,
        usage: compactionUsage(data.usage),
      };
      if (data.compactionId) state.active.compactionId = String(data.compactionId);
      return;
    }
    if (type === "compaction/end") {
      const active = state.active || {
        compactionId: String(data.compactionId || ""),
        sourceCommandId: "",
        startSeq: null,
        pruneCount: state.pruneBurst.count,
        pruneTokens: state.pruneBurst.tokens,
        summary: null,
      };
      state.active = null;
      if (!active.summary && !data.error) return;
      resetPruneBurst(state);
      const summary = active.summary;
      const error = data.error ? diagnosticText(String(data.error), 120) : "";
      const ok = Boolean(summary) && !error;
      const endSeq = typeof event.seq === "number" ? event.seq : null;
      const images = compactionSurfaceImages(session);
      const compactionId = String(summary?.compactionId || active.compactionId || "");
      const usage = summary?.usage || {};
      if (summary) {
        const detail = [
          `ok=${ok ? 1 : 0}`,
          error ? `error=${error}` : "",
          `compaction_id=${clipUtf8(compactionId, 48)}`,
          `start_seq=${active.startSeq ?? "-"} summary_seq=${summary.summarySeq ?? "-"} end_seq=${endSeq ?? "-"}`,
          `shadowed_tokens=${summary.shadowedTokens} shadowed_nodes=${summary.shadowedNodes}`,
          `summary_chars=${summary.summaryChars}`,
          `prunes=${active.pruneCount} prune_tokens=${Math.round(active.pruneTokens)}`,
          typeof usage.prompt === "number" ? `prompt_tokens=${usage.prompt}` : "",
          typeof usage.input === "number" ? `input_tokens=${usage.input}` : "",
          typeof usage.cacheRead === "number" ? `cache_read_tokens=${usage.cacheRead}` : "",
          typeof usage.cacheWrite === "number" ? `cache_write_tokens=${usage.cacheWrite}` : "",
          typeof usage.output === "number" ? `output_tokens=${usage.output}` : "",
          typeof usage.total === "number" ? `total_tokens=${usage.total}` : "",
          `provider=${clipUtf8(summary.provider, 28) || "-"} model=${clipUtf8(summary.model, 40) || "-"} max_tokens=${summary.maxTokens ?? "-"}`,
          images !== null ? `retained_images=${images}` : "",
          `offloads=${state.offloads}`,
        ].filter(Boolean).join(" ");
        emit(session, state, "compaction_summary", {
          trigger: "session_event",
          reason: `ok=${ok ? 1 : 0} shadowed_tokens=${summary.shadowedTokens} summary_chars=${summary.summaryChars} prunes=${active.pruneCount}${error ? ` error=${error}` : ""}`,
          detail,
          fields: {
            compactionId,
            ok,
            shadowedTokens: summary.shadowedTokens,
            shadowedNodes: summary.shadowedNodes,
            summaryChars: summary.summaryChars,
            pruneCount: active.pruneCount,
            pruneTokens: Math.round(active.pruneTokens),
            usage: summary.usage,
            provider: summary.provider,
            model: summary.model,
            maxTokens: summary.maxTokens,
            retainedImages: images,
            error: error || null,
            startSeq: active.startSeq,
            summarySeq: summary.summarySeq,
            endSeq,
            reason: ok ? "summary" : "error",
          },
        });
      } else {
        emit(session, state, "compaction_summary", {
          trigger: "session_event",
          reason: `ok=0 error=${error || "unknown"}`,
          detail: `ok=0 compaction_id=${clipUtf8(compactionId, 80)} error=${error || "unknown"} prunes=${active.pruneCount}`,
          fields: {
            compactionId,
            ok: false,
            error: error || "unknown",
            pruneCount: active.pruneCount,
            pruneTokens: Math.round(active.pruneTokens),
            endSeq,
            reason: "error",
          },
        });
      }
      if (ok && summary) {
        diagnostics?.compaction?.(session);
        state.pendingUsage = { compactionId, endSeq, at: Date.now() };
        queueAnchor(session, state, { compactionId, endSeq, summary });
      }
      return;
    }
    if (type === "image/offload") {
      state.offloads += Array.isArray(data.targets) ? data.targets.length : 1;
      return;
    }
    if (!state.active) flushPruneOnly(session, state, "next_event");
  }

  function emitAndAttachAnchor(agent, state, pending, step) {
    state.pendingAnchor = null;
    const notice = compactionAnchorNotice(pending.text);
    emit(agent, state, "compaction_anchor", {
      trigger: "agent_pre_step",
      reason: `delivered compaction_id=${clipUtf8(pending.compactionId, 80)}`,
      detail: `delivered=1 compaction_id=${clipUtf8(pending.compactionId, 80)} bytes=${pending.bytes} obligations=${pending.counts.obligations} confirmed=${pending.counts.confirmed} dead_ends=${pending.counts.deadEnds} open_checks=${pending.counts.openChecks}`,
      fields: {
        compactionId: pending.compactionId,
        delivered: true,
        reason: "delivered",
        bytes: pending.bytes,
        counts: pending.counts,
      },
    });
    const messages = Array.isArray(step.messages) ? [...step.messages, notice] : [notice];
    return { ...step, messages };
  }

  function deliver(agent, step) {
    if (!agent || !step || step.kind !== "enter") return step;
    const state = stateFor(agent);
    const pending = state?.pendingAnchor;
    if (!state || !pending) return step;
    if (pending.goalsPromise) {
      return pending.goalsPromise.then((goals) => {
        if (state.pendingAnchor !== pending) return step;
        if (goals) {
          const rebuilt = buildCompactionAnchor({
            compactionId: pending.compactionId,
            task: pending.taskSnapshot,
            local: state,
            goals,
          });
          pending.text = rebuilt.text;
          pending.bytes = Buffer.byteLength(rebuilt.text, "utf8");
          pending.counts = { ...rebuilt.counts, bytes: pending.bytes };
        }
        return emitAndAttachAnchor(agent, state, pending, step);
      });
    }
    return emitAndAttachAnchor(agent, state, pending, step);
  }

  function dispose(agent) {
    const state = stateFor(agent);
    if (!state) return;
    if (state.pendingAnchor) {
      const pending = state.pendingAnchor;
      state.pendingAnchor = null;
      emit(agent, state, "compaction_anchor", {
        trigger: "agent_disposed",
        reason: `cleared compaction_id=${clipUtf8(pending.compactionId, 80)}`,
        detail: `delivered=0 cleared=1 compaction_id=${clipUtf8(pending.compactionId, 80)} bytes=${pending.bytes}`,
        fields: {
          compactionId: pending.compactionId,
          delivered: false,
          reason: "cleared",
          bytes: pending.bytes,
          counts: pending.counts,
        },
      });
    }
    if (!state.active && state.pruneBurst.count > 0) {
      flushPruneOnly(agent, state, "agent_disposed");
    }
    state.active = null;
    state.pendingUsage = null;
    resetPruneBurst(state);
  }

  return { observeTool, observeEvent, recordGoal, deliver, dispose };
}
