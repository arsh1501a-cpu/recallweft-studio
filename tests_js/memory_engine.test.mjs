import assert from "node:assert/strict";
import test from "node:test";

import {
  compileHandoffCapsule,
  compileMigrationPack,
  computeKpis,
  createDemoSnapshot,
  estimateTokens,
  filterAuditFindings,
  filterMemoryNodes,
  formatProviderLabel,
  getNodeFreshness,
  getNodeLineage,
  ingestLocalText,
  normalizeLiveSnapshot
} from "../recallweft/web_ui/memory_engine.js";

test("createDemoSnapshot provides balanced multi-provider graph and pre-redacted findings", () => {
  const snapshot = createDemoSnapshot();
  assert.ok(snapshot.nodes.length >= 6);
  assert.ok(snapshot.edges.length >= 4);
  assert.ok(snapshot.anchors.length >= 4);
  assert.ok(snapshot.findings.length >= 4);

  const providers = new Set(snapshot.nodes.map((node) => node.provider));
  for (const expected of ["claude_code", "chatgpt", "claude", "gemini", "grok"]) {
    assert.ok(providers.has(expected), `missing demo provider: ${expected}`);
  }

  for (const finding of snapshot.findings) {
    assert.ok(
      finding.redacted_excerpt.includes("redacted") ||
        finding.redacted_excerpt.includes("REDACTED") ||
        finding.category === "deleted_thread_ghost",
      `finding must stay safely pre-redacted: ${finding.finding_id}`
    );
  }
});

test("filterMemoryNodes filters by provider, scope, freshness, and query", () => {
  const snapshot = createDemoSnapshot();

  const claudeCodeOnly = filterMemoryNodes(
    snapshot.nodes,
    snapshot.edges,
    snapshot.anchors,
    { provider: "claude_code", scope: "all", freshness: "all", query: "" }
  );
  assert.ok(claudeCodeOnly.length >= 1);
  assert.ok(claudeCodeOnly.every((n) => n.provider === "claude_code"));

  const globalOnly = filterMemoryNodes(
    snapshot.nodes,
    snapshot.edges,
    snapshot.anchors,
    { provider: "all", scope: "global", freshness: "all", query: "" }
  );
  assert.ok(globalOnly.length >= 1);
  assert.ok(globalOnly.every((n) => n.scope === "global"));

  const staleOnly = filterMemoryNodes(
    snapshot.nodes,
    snapshot.edges,
    snapshot.anchors,
    { provider: "all", scope: "all", freshness: "STALE", query: "" }
  );
  assert.ok(staleOnly.length >= 1);
  for (const node of staleOnly) {
    assert.equal(getNodeFreshness(node, snapshot.anchors), "STALE");
  }

  const queryMatches = filterMemoryNodes(
    snapshot.nodes,
    snapshot.edges,
    snapshot.anchors,
    { provider: "all", scope: "all", freshness: "all", query: "JWKS endpoint" }
  );
  assert.equal(queryMatches.length, 1);
  assert.equal(queryMatches[0].node_id, "mem_9f2a8b1c");
});

test("getNodeLineage returns outgoing and incoming edges", () => {
  const snapshot = createDemoSnapshot();
  const lineage = getNodeLineage("mem_9f2a8b1c", snapshot.edges);
  assert.ok(lineage.outgoing.some((edge) => edge.relation === "supersedes"));
});

test("filterAuditFindings filters by severity, category, and quarantine state", () => {
  const snapshot = createDemoSnapshot();
  const critical = filterAuditFindings(snapshot.findings, {
    severity: "CRITICAL",
    category: "all",
    state: "all",
    query: ""
  });
  assert.ok(critical.length >= 1);
  assert.ok(critical.every((f) => f.severity === "CRITICAL"));

  const ghosts = filterAuditFindings(snapshot.findings, {
    severity: "all",
    category: "deleted_thread_ghost",
    state: "quarantined",
    query: ""
  });
  assert.ok(ghosts.length >= 1);
});

test("ingestLocalText classifies global/project scopes and scrubs synthetic tokens", () => {
  const syntheticPat = ["ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2"].join("");
  const sampleText = [
    "Always prefer strict TypeScript ESM imports with zero var declarations.",
    "Never deploy without verifying src/auth/jwt.ts and port 8443.",
    "Rejected HS256 shared secrets because key rotation caused session drops.",
    `Token leaked in old log: ${syntheticPat}`
  ].join("\n");

  const result = ingestLocalText(sampleText, "claude_code");
  assert.ok(result.nodes.length >= 3);
  assert.ok(result.findings.length >= 1);

  const joinedContent = result.nodes.map((n) => n.content).join("\n");
  assert.equal(joinedContent.includes(syntheticPat), false);
  assert.ok(
    result.findings.some(
      (f) =>
        f.raw_preview_redacted.includes("***redacted***") &&
        f.redacted_excerpt.includes("[REDACTED:")
    ),
    "synthetic token should be redacted in audit findings"
  );
  assert.ok(result.nodes.some((n) => n.category === "hard_constraint"));
  assert.ok(result.nodes.some((n) => n.category === "decision_rejected"));
});

test("ingestLocalText accepts JSON chat export arrays safely", () => {
  const jsonPayload = JSON.stringify([
    {
      title: "Architecture preference",
      content: "Global preference: keep responses concise with runnable CLI commands."
    },
    {
      title: "Port binding",
      content: "TODO: verify 127.0.0.1:8787 health endpoint after migration."
    }
  ]);

  const parsed = ingestLocalText(jsonPayload, "chatgpt");
  assert.equal(parsed.nodes.length, 2);
  assert.equal(parsed.nodes[0].scope, "global");
  assert.equal(parsed.nodes[1].category, "open_loop");
});

test("compileHandoffCapsule excludes ghosts and honors tight token budgets", () => {
  const snapshot = createDemoSnapshot();
  const generous = compileHandoffCapsule(snapshot, {
    tokenBudget: 8000,
    event: "PreCompact",
    includeHardConstraints: true,
    includeRejectedDecisions: true,
    includeAcceptedDecisions: true,
    includeCommandsAndPorts: true,
    includeOpenLoops: true
  });

  assert.ok(generous.estimatedTokens > 0);
  assert.ok(generous.estimatedTokens <= 8000);
  assert.equal(generous.renderedMarkdown.includes("HMAC-SHA1"), false);
  assert.ok(generous.renderedMarkdown.includes("Hard Constraints"));
  assert.ok(generous.renderedMarkdown.includes("Rejected Decisions"));
  assert.ok(generous.staleWarnings.length >= 1);

  const tight = compileHandoffCapsule(snapshot, {
    tokenBudget: 260,
    event: "SessionStart",
    includeHardConstraints: true,
    includeRejectedDecisions: true,
    includeAcceptedDecisions: true,
    includeCommandsAndPorts: true,
    includeOpenLoops: true
  });

  assert.ok(tight.truncatedCount >= 1);
  assert.ok(tight.estimatedTokens <= 260 || tight.includedNodeIds.length <= 2);
});

test("compileMigrationPack adapts format per target assistant and blocks ghosts", () => {
  const snapshot = createDemoSnapshot();

  const claudeGlobal = compileMigrationPack(snapshot, {
    sourceProvider: "all",
    targetProvider: "claude",
    scopeFilter: "global",
    enforceGhostScrubber: true,
    excludeStale: false
  });
  assert.ok(claudeGlobal.exportedCount >= 1);
  assert.ok(claudeGlobal.payloadText.includes("<recallweft_memory"));
  assert.equal(claudeGlobal.payloadText.includes("mem_2a88f103"), false);
  assert.equal(claudeGlobal.payloadText.includes("mem_4c19d0e2"), false);

  const claudeAll = compileMigrationPack(snapshot, {
    sourceProvider: "all",
    targetProvider: "claude",
    scopeFilter: "all",
    enforceGhostScrubber: true,
    excludeStale: false
  });
  assert.ok(claudeAll.skippedQuarantined >= 1);
  assert.equal(claudeAll.payloadText.includes("mem_2a88f103"), false);

  const chatgptClean = compileMigrationPack(snapshot, {
    sourceProvider: "all",
    targetProvider: "chatgpt",
    scopeFilter: "all",
    enforceGhostScrubber: true,
    excludeStale: true
  });
  assert.ok(chatgptClean.skippedStale >= 1);
  assert.ok(chatgptClean.payloadText.includes("ChatGPT"));
});

test("computeKpis, estimateTokens, formatProviderLabel, and normalizeLiveSnapshot behave deterministically", () => {
  const snapshot = createDemoSnapshot();
  const kpis = computeKpis(snapshot, 8000, 1800);
  assert.equal(kpis.indexedMemories, snapshot.nodes.filter((n) => n.status !== "quarantined").length);
  assert.ok(kpis.quarantinedGhosts >= 1);
  assert.ok(kpis.staleFileAnchors >= 1);
  assert.equal(kpis.handoffTokenBudget, 8000);

  assert.equal(estimateTokens(""), 0);
  assert.equal(estimateTokens("abcd"), 1);
  assert.equal(formatProviderLabel("claude_code"), "Claude Code");

  assert.equal(normalizeLiveSnapshot(null), null);
  assert.equal(normalizeLiveSnapshot({}), null);
  const roundTripped = normalizeLiveSnapshot(snapshot);
  assert.ok(roundTripped !== null);
  assert.equal(roundTripped.nodes.length, snapshot.nodes.length);

  const serverShape = normalizeLiveSnapshot({
    nodes: [
      {
        node_id: "mem_srv_1",
        provider: "claude",
        scope: "global",
        category: "preference",
        topic_key: "ui.theme",
        title: "Dark mode",
        content: "Always use slate dark mode.",
        timestamp: "2026-12-11T16:00:00Z",
        status: "active",
        metadata: { model: "claude-3-7-sonnet" }
      }
    ],
    edges: [],
    anchors: [],
    quarantine: [
      {
        finding_id: "aud_srv_1",
        rule: "github_pat",
        category: "secret_leak",
        severity: "CRITICAL",
        redacted_excerpt: "ghp_***redacted***",
        quarantined: true
      }
    ]
  });
  assert.ok(serverShape !== null);
  assert.equal(serverShape.nodes[0].model, "claude-3-7-sonnet");
  assert.equal(serverShape.findings.length, 1);
  assert.equal(serverShape.findings[0].finding_id, "aud_srv_1");
});
