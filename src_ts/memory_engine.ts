export type ProviderId =
  | "chatgpt"
  | "claude"
  | "gemini"
  | "grok"
  | "claude_code"
  | "markdown"
  | "json";

export type MemoryScope = "global" | "project";

export type MemoryCategory =
  | "preference"
  | "hard_constraint"
  | "decision_accepted"
  | "decision_rejected"
  | "fact"
  | "command_port"
  | "open_loop"
  | "ghost_artifact";

export type EdgeRelation = "supersedes" | "conflicts_with" | "supports" | "anchored_to";

export type AnchorStatus = "FRESH" | "STALE" | "MISSING";

export type NodeFreshness = AnchorStatus | "GHOST" | "UNANCHORED";

export type AuditSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface MemoryNode {
  node_id: string;
  provider: string;
  model: string;
  scope: MemoryScope;
  category: MemoryCategory;
  topic_key: string;
  title: string;
  content: string;
  rationale: string;
  timestamp: string;
  relative_age: string;
  source_thread: string;
  status: string;
  confidence: number;
  file_refs: string[];
  line_range: string;
  metadata: Record<string, string | number | boolean>;
}

export interface MemoryEdge {
  edge_id: string;
  source_id: string;
  target_id: string;
  relation: EdgeRelation;
  reason: string;
  created_at: string;
}

export interface FileAnchor {
  anchor_id: string;
  node_id: string;
  rel_path: string;
  expected_sha256: string;
  actual_sha256: string | null;
  status: AnchorStatus;
  checked_at: string;
}

export interface AuditFinding {
  finding_id: string;
  rule: string;
  category: string;
  severity: AuditSeverity;
  raw_preview_redacted: string;
  redacted_excerpt: string;
  source_provider: string;
  source_thread: string;
  quarantined: boolean;
  created_at: string;
}

export interface WorkspaceSnapshot {
  version: string;
  nodes: MemoryNode[];
  edges: MemoryEdge[];
  anchors: FileAnchor[];
  findings: AuditFinding[];
  default_budget: number;
}

export interface GraphFilterOptions {
  provider: string;
  scope: "all" | MemoryScope;
  freshness: "all" | NodeFreshness;
  query: string;
}

export interface AuditFilterOptions {
  severity: string;
  category: string;
  state: "all" | "quarantined" | "approved";
  query: string;
}

export interface HandoffOptions {
  tokenBudget: number;
  event: "PreCompact" | "SessionStart";
  includeHardConstraints: boolean;
  includeRejectedDecisions: boolean;
  includeAcceptedDecisions: boolean;
  includeCommandsAndPorts: boolean;
  includeOpenLoops: boolean;
  selectedNodeIds?: string[];
}

export interface CompiledHandoff {
  capsuleId: string;
  event: "PreCompact" | "SessionStart";
  tokenBudget: number;
  estimatedTokens: number;
  utilizationPct: number;
  truncatedCount: number;
  includedNodeIds: string[];
  blockedGhostCount: number;
  staleWarnings: FileAnchor[];
  renderedMarkdown: string;
  capsuleJson: Record<string, unknown>;
}

export interface MigrationOptions {
  sourceProvider: string;
  targetProvider: string;
  scopeFilter: "all" | MemoryScope;
  enforceGhostScrubber: boolean;
  excludeStale: boolean;
}

export interface CompiledMigration {
  sourceProvider: string;
  targetProvider: string;
  scopeFilter: "all" | MemoryScope;
  exportedCount: number;
  skippedQuarantined: number;
  skippedStale: number;
  staleWarningCount: number;
  payloadText: string;
  payloadJson: Record<string, unknown>;
}

export interface DashboardKpis {
  indexedMemories: number;
  globalMemories: number;
  projectMemories: number;
  quarantinedGhosts: number;
  staleFileAnchors: number;
  handoffTokensUsed: number;
  handoffTokenBudget: number;
  handoffUtilizationPct: number;
}

export interface LocalIngestResult {
  nodes: MemoryNode[];
  findings: AuditFinding[];
  summary: string;
}

const PROVIDER_LABELS: Record<string, string> = {
  all: "All",
  chatgpt: "ChatGPT",
  claude: "Claude",
  gemini: "Gemini",
  grok: "Grok",
  claude_code: "Claude Code",
  markdown: "Markdown",
  json: "JSON"
};

const CATEGORY_LABELS: Record<string, string> = {
  preference: "Preference",
  hard_constraint: "Hard Constraint",
  decision_accepted: "Accepted Decision",
  decision_rejected: "Rejected Decision",
  fact: "Fact",
  command_port: "Command / Port",
  open_loop: "Open Loop",
  ghost_artifact: "Ghost Artifact"
};

interface SecretRuleSpec {
  rule: string;
  category: string;
  severity: AuditSeverity;
  pattern: RegExp;
  replacement: string;
}

const SECRET_RULES: readonly SecretRuleSpec[] = [
  {
    rule: "github_pat_scrub",
    category: "secret_leak",
    severity: "CRITICAL",
    pattern: new RegExp(["\\b(?:gh", "p|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\\b"].join(""), "g"),
    replacement: "ghp_***redacted***"
  },
  {
    rule: "github_fine_pat_scrub",
    category: "secret_leak",
    severity: "CRITICAL",
    pattern: new RegExp(["\\bgithub", "_pat_[A-Za-z0-9_]{16,}\\b"].join(""), "g"),
    replacement: "github_pat_***redacted***"
  },
  {
    rule: "aws_access_key_scrub",
    category: "secret_leak",
    severity: "CRITICAL",
    pattern: new RegExp(["\\b(?:AK", "IA|ASIA)[0-9A-Z]{16}\\b"].join(""), "g"),
    replacement: "AKIA***redacted***"
  },
  {
    rule: "api_bearer_key_scrub",
    category: "secret_leak",
    severity: "HIGH",
    pattern: new RegExp(
      ["\\bsk", "-(?:live|test|proj|svcacct)-[A-Za-z0-9_-]{12,}\\b"].join(""),
      "g"
    ),
    replacement: "sk-***redacted***"
  },
  {
    rule: "slack_token_scrub",
    category: "secret_leak",
    severity: "HIGH",
    pattern: new RegExp(["\\bxox", "[baprs]-[A-Za-z0-9-]{10,}\\b"].join(""), "g"),
    replacement: "xoxb-***redacted***"
  },
  {
    rule: "pem_key_header_scrub",
    category: "key_material",
    severity: "CRITICAL",
    pattern: new RegExp(
      ["[-]{5}BEGIN\\s+(?:[A-Z]+\\s+)?PRI", "VATE\\s+KEY[-]{5}"].join(""),
      "g"
    ),
    replacement: "[REDACTED_KEY_HEADER]"
  },
  {
    rule: "pii_email_scrub",
    category: "pii",
    severity: "MEDIUM",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: "user-***@redacted.invalid"
  }
];

function fnv1aHex(input: string): string {
  let hash = 0x811c9dc5;
  for (let idx = 0; idx < input.length; idx += 1) {
    hash ^= input.charCodeAt(idx);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, "0");
}

export function formatProviderLabel(provider: string): string {
  const key = provider.trim().toLowerCase();
  return PROVIDER_LABELS[key] ?? provider;
}

export function formatCategoryLabel(category: string): string {
  const key = category.trim().toLowerCase();
  return CATEGORY_LABELS[key] ?? category;
}

export function estimateTokens(text: string): number {
  const trimmed = text.trim();
  if (!trimmed) {
    return 0;
  }
  return Math.max(1, Math.ceil(trimmed.length / 4));
}

export function createDemoSnapshot(): WorkspaceSnapshot {
  return {
    version: "0.1.0",
    default_budget: 8000,
    nodes: [
      {
        node_id: "mem_9f2a8b1c",
        provider: "claude_code",
        model: "claude-3-7-sonnet",
        scope: "project",
        category: "decision_accepted",
        topic_key: "auth.jwt.rotation",
        title: "Ed25519 JWT Asymmetric Key Rotation",
        content:
          "JWT rotation middleware enforces EdDSA (Ed25519) asymmetric keys with 15m access TTL and Redis-backed JTI revocation.",
        rationale:
          "Refactored src/auth/jwt.ts to replace HS256 shared secrets with Ed25519 keypairs. Public key JWKS endpoint cached at edge for 300s. Any token missing 'kid' header is rejected with 401.",
        timestamp: "2026-12-11T15:35:00Z",
        relative_age: "12m ago",
        source_thread: "claude-code/session-auth-rotation",
        status: "active",
        confidence: 0.96,
        file_refs: ["src/auth/jwt.ts"],
        line_range: "L42-L118",
        metadata: { verified_by: "test_jwt_rotation", ttl_sec: 900 }
      },
      {
        node_id: "mem_4c19d0e2",
        provider: "chatgpt",
        model: "gpt-4o",
        scope: "project",
        category: "hard_constraint",
        topic_key: "db.pgbouncer.mode",
        title: "PgBouncer Transaction Mode Constraint",
        content:
          "Primary PostgreSQL connection pooler uses PgBouncer in transaction mode; prepared statements must be disabled.",
        rationale:
          "Named prepared statements do not persist across pooled backend connections in transaction pooling mode and cause intermittent SQLSTATE 26000 crashes.",
        timestamp: "2026-12-11T14:45:00Z",
        relative_age: "1h ago",
        source_thread: "chatgpt/conv-pgbouncer-tuning",
        status: "active",
        confidence: 0.94,
        file_refs: ["config/db.yml"],
        line_range: "L14-L39",
        metadata: { pool_mode: "transaction" }
      },
      {
        node_id: "mem_7e31a4b9",
        provider: "claude",
        model: "claude-3-7-sonnet",
        scope: "global",
        category: "preference",
        topic_key: "ts.esm.imports",
        title: "Strict ESM Relative .js Extensions",
        content:
          "All TypeScript monorepo packages must export explicit '.js' extensions in ESM relative imports for Node 22 compatibility.",
        rationale:
          "Ensures compiled JavaScript executes natively under Node ESM resolution without custom experimental flags.",
        timestamp: "2026-12-11T12:30:00Z",
        relative_age: "3h ago",
        source_thread: "claude/chat-monorepo-esm",
        status: "active",
        confidence: 0.92,
        file_refs: ["tsconfig.base.json"],
        line_range: "L1-L28",
        metadata: { portable: true }
      },
      {
        node_id: "mem_2a88f103",
        provider: "gemini",
        model: "gemini-2.5-pro",
        scope: "project",
        category: "ghost_artifact",
        topic_key: "webhook.v1.hmac",
        title: "Deprecated HMAC-SHA1 Webhook Verifier",
        content:
          "Legacy v1 REST webhook signature verification used HMAC-SHA1; deprecated and scheduled for quarantine.",
        rationale:
          "Source conversation deleted after v2 Ed25519 webhook rollout; retained solely in ghost quarantine audit log.",
        timestamp: "2026-12-11T09:15:00Z",
        relative_age: "6h ago",
        source_thread: "gemini/deleted-thread-webhook-v1",
        status: "quarantined",
        confidence: 0.41,
        file_refs: ["legacy/v1.ts"],
        line_range: "L8-L54",
        metadata: { deleted_source: true }
      },
      {
        node_id: "mem_5b04c7d1",
        provider: "grok",
        model: "grok-3",
        scope: "global",
        category: "decision_accepted",
        topic_key: "handoff.snapshot.jsonl",
        title: "Deterministic PreCompact JSONL Snapshots",
        content:
          "PreCompact handoff snapshots serialize top-k semantic graph edges into deterministic JSONL under '.recallweft/handoff.jsonl'.",
        rationale:
          "Canonical key ordering preserves stable checksums across repeated compaction triggers.",
        timestamp: "2026-12-10T15:50:00Z",
        relative_age: "1d ago",
        source_thread: "grok/thread-handoff-format",
        status: "active",
        confidence: 0.89,
        file_refs: ["src/handoff/packer.ts"],
        line_range: "L19-L96",
        metadata: { portable: true }
      },
      {
        node_id: "mem_c3d8e201",
        provider: "claude_code",
        model: "claude-3-7-sonnet",
        scope: "project",
        category: "command_port",
        topic_key: "runtime.ports.local",
        title: "Loopback Bindings & Blocked Ports",
        content:
          "Bind local workbench exclusively to 127.0.0.1:8787 (`recallweft serve-ui`) and run stdio MCP via `python -m recallweft.mcp_server`; do not bind port 3000.",
        rationale:
          "Port 3000 conflicts with local reverse proxy; loopback-only binding prevents external LAN exposure.",
        timestamp: "2026-12-11T11:20:00Z",
        relative_age: "4h ago",
        source_thread: "claude-code/session-local-ports",
        status: "active",
        confidence: 0.95,
        file_refs: ["recallweft/server.py"],
        line_range: "L1-L64",
        metadata: { port: 8787, host: "127.0.0.1" }
      },
      {
        node_id: "mem_8a2f11c0",
        provider: "claude_code",
        model: "claude-3-7-sonnet",
        scope: "project",
        category: "decision_rejected",
        topic_key: "auth.jwt.hs256",
        title: "Rejected HS256 Shared-Secret Signing",
        content:
          "Rejected HS256 symmetric JWT signing across edge workers because zero-downtime key rotation failed under multi-region caches.",
        rationale:
          "Symmetric rotation caused immediate 401 bursts when worker edges fetched stale secrets; replaced by Ed25519 JWKS.",
        timestamp: "2026-12-09T18:10:00Z",
        relative_age: "2d ago",
        source_thread: "claude-code/session-auth-postmortem",
        status: "superseded",
        confidence: 0.91,
        file_refs: ["src/auth/jwt.ts"],
        line_range: "L1-L40",
        metadata: { replaced_by: "mem_9f2a8b1c" }
      },
      {
        node_id: "mem_f19e6b44",
        provider: "chatgpt",
        model: "gpt-4o",
        scope: "project",
        category: "open_loop",
        topic_key: "importers.zip.bounds",
        title: "Verify Takeout Zip-Slip & Size Bounds",
        content:
          "Open loop: add regression fixture verifying nested Gemini Takeout zip-slip path rejection and 64 MB uncompressed member ceiling.",
        rationale:
          "Streaming importer guards single JSON files cleanly; nested multi-archive zip boundaries still await edge-case test vectors.",
        timestamp: "2026-12-11T10:10:00Z",
        relative_age: "5h ago",
        source_thread: "chatgpt/conv-takeout-audit",
        status: "active",
        confidence: 0.87,
        file_refs: ["recallweft/importers.py"],
        line_range: "L118-L182",
        metadata: { priority: "high" }
      }
    ],
    edges: [
      {
        edge_id: "edge_01_sup",
        source_id: "mem_9f2a8b1c",
        target_id: "mem_8a2f11c0",
        relation: "supersedes",
        reason: "Ed25519 asymmetric JWKS replaces rejected HS256 shared secret signing.",
        created_at: "2026-12-11T15:35:00Z"
      },
      {
        edge_id: "edge_02_conf",
        source_id: "mem_4c19d0e2",
        target_id: "mem_4c19d000",
        relation: "conflicts_with",
        reason: "Session-mode prepared statement cache conflicts with PgBouncer transaction mode.",
        created_at: "2026-12-11T14:45:00Z"
      },
      {
        edge_id: "edge_03_sup",
        source_id: "mem_7e31a4b9",
        target_id: "mem_1d04a011",
        relation: "supersedes",
        reason: "Explicit .js extensions supersede extensionless TypeScript relative paths.",
        created_at: "2026-12-11T12:30:00Z"
      },
      {
        edge_id: "edge_04_conf",
        source_id: "mem_2a88f103",
        target_id: "mem_9f2a8b1c",
        relation: "conflicts_with",
        reason: "Legacy HMAC-SHA1 ghost memory contradicts Ed25519 asymmetric signing policy.",
        created_at: "2026-12-11T09:15:00Z"
      },
      {
        edge_id: "edge_05_sup",
        source_id: "mem_5b04c7d1",
        target_id: "mem_3a11e901",
        relation: "supersedes",
        reason: "Deterministic JSONL snapshots replace unsorted Markdown compaction dumps.",
        created_at: "2026-12-10T15:50:00Z"
      }
    ],
    anchors: [
      {
        anchor_id: "anc_jwt_01",
        node_id: "mem_9f2a8b1c",
        rel_path: "src/auth/jwt.ts",
        expected_sha256: "9f4a8b1c7d3e2f0a1b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4ec2e1",
        actual_sha256: "9f4a8b1c7d3e2f0a1b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4ec2e1",
        status: "FRESH",
        checked_at: "2026-12-11T15:40:00Z"
      },
      {
        anchor_id: "anc_db_02",
        node_id: "mem_4c19d0e2",
        rel_path: "config/db.yml",
        expected_sha256: "3b1d7c8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f48a04",
        actual_sha256: "77a210f4c3d901aabbccddeeff11223344556677889900aabbccddeeff0912",
        status: "STALE",
        checked_at: "2026-12-11T15:40:00Z"
      },
      {
        anchor_id: "anc_ts_03",
        node_id: "mem_7e31a4b9",
        rel_path: "tsconfig.base.json",
        expected_sha256: "7c2e4a6b8d0f1e3a5c7b9d2e4f6a8c0b1d3e5f7a9c2b4d6e8f0a1c3e5b71f90",
        actual_sha256: "7c2e4a6b8d0f1e3a5c7b9d2e4f6a8c0b1d3e5f7a9c2b4d6e8f0a1c3e5b71f90",
        status: "FRESH",
        checked_at: "2026-12-11T15:40:00Z"
      },
      {
        anchor_id: "anc_pack_04",
        node_id: "mem_5b04c7d1",
        rel_path: "src/handoff/packer.ts",
        expected_sha256: "5e9a1c3e7b9d2f4a6c8e0b2d4f6a8c0e1b3d5f7a9c1e3b5d7f9a1c3e5b744b2",
        actual_sha256: "5e9a1c3e7b9d2f4a6c8e0b2d4f6a8c0e1b3d5f7a9c1e3b5d7f9a1c3e5b744b2",
        status: "FRESH",
        checked_at: "2026-12-11T15:40:00Z"
      },
      {
        anchor_id: "anc_imp_05",
        node_id: "mem_f19e6b44",
        rel_path: "recallweft/importers.py",
        expected_sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00",
        actual_sha256: "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa",
        status: "STALE",
        checked_at: "2026-12-11T15:40:00Z"
      },
      {
        anchor_id: "anc_srv_06",
        node_id: "mem_c3d8e201",
        rel_path: "recallweft/server.py",
        expected_sha256: "2d4f6a8c0e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f0a2c4e6b8d0f1a3c5e79a12",
        actual_sha256: "2d4f6a8c0e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f0a2c4e6b8d0f1a3c5e79a12",
        status: "FRESH",
        checked_at: "2026-12-11T15:40:00Z"
      }
    ],
    findings: [
      {
        finding_id: "aud_ghp_01",
        rule: "github_pat_scrub",
        category: "secret_leak",
        severity: "CRITICAL",
        raw_preview_redacted:
          "env.GITHUB_TOKEN = \"ghp_***redacted***\" # captured during CI debugging",
        redacted_excerpt:
          "env.GITHUB_TOKEN = \"[REDACTED:github_pat]\" # quarantined before graph persistence",
        source_provider: "chatgpt",
        source_thread: "chatgpt/conv-ci-debug-old",
        quarantined: true,
        created_at: "2026-12-11T13:15:00Z"
      },
      {
        finding_id: "aud_aws_02",
        rule: "aws_access_key_scrub",
        category: "secret_leak",
        severity: "CRITICAL",
        raw_preview_redacted:
          "AWS_ACCESS_KEY_ID=AKIA***redacted*** AWS_REGION=us-east-1",
        redacted_excerpt:
          "AWS_ACCESS_KEY_ID=[REDACTED:aws_access_key] AWS_REGION=us-east-1",
        source_provider: "claude",
        source_thread: "claude/chat-s3-export-script",
        quarantined: true,
        created_at: "2026-12-11T11:50:00Z"
      },
      {
        finding_id: "aud_sk_03",
        rule: "api_bearer_key_scrub",
        category: "secret_leak",
        severity: "HIGH",
        raw_preview_redacted:
          "Authorization: Bearer sk-***redacted*** (copied from curl snippet)",
        redacted_excerpt:
          "Authorization: Bearer [REDACTED:api_bearer_key] (scrubbed from curl snippet)",
        source_provider: "grok",
        source_thread: "grok/thread-curl-benchmark",
        quarantined: true,
        created_at: "2026-12-11T10:05:00Z"
      },
      {
        finding_id: "aud_ghost_04",
        rule: "deleted_thread_orphan",
        category: "deleted_thread_ghost",
        severity: "HIGH",
        raw_preview_redacted:
          "Legacy v1 REST webhook signature verification used HMAC-SHA1 (deleted source thread)",
        redacted_excerpt:
          "[QUARANTINED_GHOST:deleted_thread] legacy/v1.ts HMAC-SHA1 directive blocked from migration",
        source_provider: "gemini",
        source_thread: "gemini/deleted-thread-webhook-v1",
        quarantined: true,
        created_at: "2026-12-11T09:15:00Z"
      },
      {
        finding_id: "aud_pii_05",
        rule: "pii_email_scrub",
        category: "pii",
        severity: "MEDIUM",
        raw_preview_redacted:
          "On-call escalation alias ops-***@example.invalid copied in incident prompt",
        redacted_excerpt:
          "On-call escalation alias user-***@redacted.invalid anonymized in global profile",
        source_provider: "claude_code",
        source_thread: "claude-code/session-incident-notes",
        quarantined: true,
        created_at: "2026-12-11T08:40:00Z"
      }
    ]
  };
}

export function getNodeAnchors(
  nodeId: string,
  anchors: readonly FileAnchor[]
): FileAnchor[] {
  return anchors.filter((anchor) => anchor.node_id === nodeId);
}

export function getNodeFreshness(
  node: MemoryNode,
  anchors: readonly FileAnchor[]
): NodeFreshness {
  if (node.status === "quarantined" || node.category === "ghost_artifact") {
    return "GHOST";
  }
  const linked = getNodeAnchors(node.node_id, anchors);
  if (linked.length === 0) {
    if (node.status === "stale") {
      return "STALE";
    }
    return "UNANCHORED";
  }
  if (linked.some((anchor) => anchor.status === "MISSING")) {
    return "MISSING";
  }
  if (linked.some((anchor) => anchor.status === "STALE")) {
    return "STALE";
  }
  return "FRESH";
}

export function getNodeLineage(
  nodeId: string,
  edges: readonly MemoryEdge[]
): { outgoing: MemoryEdge[]; incoming: MemoryEdge[] } {
  return {
    outgoing: edges.filter((edge) => edge.source_id === nodeId),
    incoming: edges.filter((edge) => edge.target_id === nodeId)
  };
}

export function filterMemoryNodes(
  nodes: readonly MemoryNode[],
  edges: readonly MemoryEdge[],
  anchors: readonly FileAnchor[],
  options: GraphFilterOptions
): MemoryNode[] {
  const queryNorm = options.query.trim().toLowerCase();
  const providerNorm = options.provider.trim().toLowerCase();

  return nodes.filter((node) => {
    if (providerNorm !== "all" && node.provider.toLowerCase() !== providerNorm) {
      return false;
    }
    if (options.scope !== "all" && node.scope !== options.scope) {
      return false;
    }
    const freshness = getNodeFreshness(node, anchors);
    if (options.freshness !== "all" && freshness !== options.freshness) {
      return false;
    }
    if (!queryNorm) {
      return true;
    }

    const linkedAnchors = getNodeAnchors(node.node_id, anchors);
    const linkedEdges = edges.filter(
      (edge) => edge.source_id === node.node_id || edge.target_id === node.node_id
    );
    const haystack = [
      node.node_id,
      node.provider,
      node.model,
      node.scope,
      node.category,
      node.topic_key,
      node.title,
      node.content,
      node.rationale,
      node.source_thread,
      ...node.file_refs,
      ...linkedAnchors.map((a) => `${a.rel_path} ${a.expected_sha256} ${a.status}`),
      ...linkedEdges.map((e) => `${e.relation} ${e.target_id} ${e.source_id}`)
    ]
      .join(" ")
      .toLowerCase();

    return haystack.includes(queryNorm);
  });
}

export function filterAuditFindings(
  findings: readonly AuditFinding[],
  options: AuditFilterOptions
): AuditFinding[] {
  const q = options.query.trim().toLowerCase();
  return findings.filter((item) => {
    if (options.severity !== "all" && item.severity !== options.severity) {
      return false;
    }
    if (options.category !== "all" && item.category !== options.category) {
      return false;
    }
    if (options.state === "quarantined" && !item.quarantined) {
      return false;
    }
    if (options.state === "approved" && item.quarantined) {
      return false;
    }
    if (!q) {
      return true;
    }
    const haystack = [
      item.finding_id,
      item.rule,
      item.category,
      item.severity,
      item.raw_preview_redacted,
      item.redacted_excerpt,
      item.source_provider,
      item.source_thread
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(q);
  });
}

function redactAndCollectFindings(
  line: string,
  provider: string,
  thread: string
): { cleanText: string; findings: AuditFinding[] } {
  let cleanText = line;
  const findings: AuditFinding[] = [];
  const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

  for (const spec of SECRET_RULES) {
    const matcher = new RegExp(spec.pattern.source, spec.pattern.flags);
    if (matcher.test(cleanText)) {
      const maskedPreview = cleanText.replace(
        new RegExp(spec.pattern.source, spec.pattern.flags),
        spec.replacement
      );
      const redactedOut = cleanText.replace(
        new RegExp(spec.pattern.source, spec.pattern.flags),
        `[REDACTED:${spec.rule}]`
      );
      cleanText = redactedOut;
      findings.push({
        finding_id: `aud_loc_${fnv1aHex(`${spec.rule}|${maskedPreview}`)}`,
        rule: spec.rule,
        category: spec.category,
        severity: spec.severity,
        raw_preview_redacted: maskedPreview,
        redacted_excerpt: redactedOut,
        source_provider: provider,
        source_thread: thread,
        quarantined: true,
        created_at: now
      });
    }
  }
  return { cleanText, findings };
}

function classifyScopeAndCategory(text: string): {
  scope: MemoryScope;
  category: MemoryCategory;
} {
  const lower = text.toLowerCase();
  let category: MemoryCategory = "fact";

  if (/\b(never|must not|forbidden|strictly|always enforce|constraint|disable)\b/.test(lower)) {
    category = "hard_constraint";
  } else if (/\b(rejected|deprecated|abandoned|dropped|failed because|avoid)\b/.test(lower)) {
    category = "decision_rejected";
  } else if (/\b(todo|open loop|pending|follow up|follow-up|verify later|remaining)\b/.test(lower)) {
    category = "open_loop";
  } else if (/\b(port|127\.0\.0\.1|localhost|npm |pytest|uvicorn|serve-ui|mcp_server)\b/.test(lower)) {
    category = "command_port";
  } else if (/\b(decided|adopted|switched to|enforces|replaced with|using)\b/.test(lower)) {
    category = "decision_accepted";
  } else if (/\b(prefer|preference|style|tone|always use|global)\b/.test(lower)) {
    category = "preference";
  }

  const isProjectSpecific =
    /(?:src\/|recallweft\/|config\/|\.ts\b|\.py\b|\.yml\b|\.json\b|127\.0\.0\.1|port \d+)/i.test(
      text
    ) ||
    category === "command_port" ||
    category === "open_loop" ||
    category === "hard_constraint" ||
    category === "decision_rejected";

  const scope: MemoryScope =
    category === "preference" || (!isProjectSpecific && /\bglobal\b/i.test(lower))
      ? "global"
      : "project";

  return { scope, category };
}

function extractFileRefs(text: string): string[] {
  const matches = text.match(/[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+/g);
  if (!matches) {
    return [];
  }
  return Array.from(new Set(matches));
}

function extractLinesFromInput(rawText: string): Array<{ title: string; content: string }> {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return [];
  }

  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      const records: unknown[] = Array.isArray(parsed)
        ? parsed
        : typeof parsed === "object" &&
            parsed !== null &&
            "nodes" in parsed &&
            Array.isArray((parsed as { nodes: unknown }).nodes)
          ? (parsed as { nodes: unknown[] }).nodes
          : typeof parsed === "object" &&
              parsed !== null &&
              "messages" in parsed &&
              Array.isArray((parsed as { messages: unknown }).messages)
            ? (parsed as { messages: unknown[] }).messages
            : [parsed];

      const extracted: Array<{ title: string; content: string }> = [];
      for (const item of records) {
        if (typeof item === "string" && item.trim()) {
          extracted.push({ title: item.trim().slice(0, 56), content: item.trim() });
        } else if (typeof item === "object" && item !== null) {
          const obj = item as Record<string, unknown>;
          const rawContent =
            typeof obj.content === "string"
              ? obj.content
              : typeof obj.text === "string"
                ? obj.text
                : typeof obj.message === "string"
                  ? obj.message
                  : "";
          if (rawContent.trim()) {
            const rawTitle =
              typeof obj.title === "string" && obj.title.trim()
                ? obj.title.trim()
                : rawContent.trim().slice(0, 56);
            extracted.push({ title: rawTitle, content: rawContent.trim() });
          }
        }
      }
      if (extracted.length > 0) {
        return extracted;
      }
    } catch (_err) {
      // Fall through to line-by-line text ingestion when input is not valid JSON
    }
  }

  return trimmed
    .split(/\r?\n+/)
    .map((line) => line.replace(/^[-*•\d.)\s]+/, "").trim())
    .filter((line) => line.length >= 6)
    .map((line) => ({ title: line.slice(0, 56), content: line }));
}

export function ingestLocalText(
  rawText: string,
  provider = "claude_code",
  overrideScope?: MemoryScope
): LocalIngestResult {
  const entries = extractLinesFromInput(rawText);
  const nodes: MemoryNode[] = [];
  const findings: AuditFinding[] = [];
  const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const threadId = `${provider}/local-browser-ingest`;

  for (const entry of entries) {
    const scrubbed = redactAndCollectFindings(entry.content, provider, threadId);
    findings.push(...scrubbed.findings);

    const classified = classifyScopeAndCategory(scrubbed.cleanText);
    const scope = overrideScope ?? classified.scope;
    const isSecretOnly = scrubbed.findings.length > 0 && scrubbed.cleanText.includes("[REDACTED:");
    const category: MemoryCategory = isSecretOnly ? "ghost_artifact" : classified.category;
    const status = isSecretOnly ? "quarantined" : "active";
    const fileRefs = extractFileRefs(scrubbed.cleanText);
    const nodeId = `mem_${fnv1aHex(`${provider}|${scope}|${scrubbed.cleanText}`)}`;

    nodes.push({
      node_id: nodeId,
      provider,
      model: `${provider}-local`,
      scope,
      category,
      topic_key: `${scope}.${category}`,
      title: entry.title,
      content: scrubbed.cleanText,
      rationale: isSecretOnly
        ? "Automatically quarantined during local browser secret/PII audit."
        : "Captured via RecallWeft Workbench local browser analyzer.",
      timestamp: now,
      relative_age: "just now",
      source_thread: threadId,
      status,
      confidence: isSecretOnly ? 0.35 : 0.86,
      file_refs: fileRefs,
      line_range: fileRefs.length > 0 ? "L1-L40" : "N/A",
      metadata: { ingested_locally: true }
    });
  }

  const summary = `Parsed ${nodes.length} memory node(s); quarantined ${findings.length} ghost/secret finding(s).`;
  return { nodes, findings, summary };
}

export function compileHandoffCapsule(
  snapshot: WorkspaceSnapshot,
  options: HandoffOptions
): CompiledHandoff {
  const budget = Math.max(200, Math.min(64000, Math.round(options.tokenBudget)));
  const selectedSet =
    options.selectedNodeIds && options.selectedNodeIds.length > 0
      ? new Set(options.selectedNodeIds)
      : null;

  const activeNodes = snapshot.nodes.filter(
    (node) => node.status !== "quarantined" && node.category !== "ghost_artifact"
  );
  const blockedGhostCount = snapshot.nodes.length - activeNodes.length;

  const tierOrder: Array<{
    enabled: boolean;
    heading: string;
    matcher: (node: MemoryNode) => boolean;
  }> = [
    {
      enabled: options.includeHardConstraints,
      heading: "Hard Constraints",
      matcher: (n) => n.category === "hard_constraint"
    },
    {
      enabled: options.includeRejectedDecisions,
      heading: "Rejected Decisions & Rationale",
      matcher: (n) => n.category === "decision_rejected"
    },
    {
      enabled: options.includeCommandsAndPorts,
      heading: "Active Commands, Ports & Anchors",
      matcher: (n) => n.category === "command_port"
    },
    {
      enabled: options.includeAcceptedDecisions,
      heading: "Accepted Decisions & Preferences",
      matcher: (n) => n.category === "decision_accepted" || n.category === "preference" || n.category === "fact"
    },
    {
      enabled: options.includeOpenLoops,
      heading: "Open Loops",
      matcher: (n) => n.category === "open_loop"
    }
  ];

  const headerLines = [
    `# RecallWeft ${options.event} Handoff Capsule`,
    `- Event: \`${options.event}\` | Token Budget: \`${budget}\` | Ghosts Blocked: \`${blockedGhostCount}\``,
    ""
  ];
  let runningTokens = estimateTokens(headerLines.join("\n"));
  let truncatedCount = 0;
  const includedNodeIds: string[] = [];
  const sectionOutputs: string[] = [...headerLines];
  const packedSections: Record<string, Array<Record<string, unknown>>> = {};

  for (const tier of tierOrder) {
    if (!tier.enabled) {
      continue;
    }
    const candidates = activeNodes.filter((node) => tier.matcher(node));

    candidates.sort((a, b) => {
      const aSel = selectedSet?.has(a.node_id) ? 1 : 0;
      const bSel = selectedSet?.has(b.node_id) ? 1 : 0;
      if (aSel !== bSel) {
        return bSel - aSel;
      }
      return b.confidence - a.confidence;
    });

    const tierLines: string[] = [];
    const jsonBucket: Array<Record<string, unknown>> = [];

    for (const node of candidates) {
      const freshness = getNodeFreshness(node, snapshot.anchors);
      const staleTag = freshness === "STALE" || freshness === "MISSING" ? ` [${freshness}]` : "";
      const refTag = node.file_refs.length > 0 ? ` (${node.file_refs.join(", ")})` : "";
      const rationalePart = node.rationale ? ` — Rationale: ${node.rationale}` : "";
      const line = `- **${node.node_id}** [${formatProviderLabel(node.provider)}/${node.scope}]${staleTag}${refTag}: ${node.content}${rationalePart}`;
      const lineTokens = estimateTokens(line);

      if (runningTokens + lineTokens > budget && includedNodeIds.length > 0) {
        truncatedCount += 1;
        continue;
      }

      runningTokens += lineTokens;
      includedNodeIds.push(node.node_id);
      tierLines.push(line);
      jsonBucket.push({
        node_id: node.node_id,
        provider: node.provider,
        scope: node.scope,
        category: node.category,
        freshness,
        content: node.content,
        rationale: node.rationale,
        file_refs: node.file_refs
      });
    }

    if (tierLines.length > 0) {
      sectionOutputs.push(`## ${tier.heading}`, ...tierLines, "");
      packedSections[tier.heading] = jsonBucket;
    }
  }

  const includedSet = new Set(includedNodeIds);
  const staleWarnings = snapshot.anchors.filter(
    (anchor) =>
      (anchor.status === "STALE" || anchor.status === "MISSING") &&
      (includedSet.size === 0 || includedSet.has(anchor.node_id))
  );

  if (staleWarnings.length > 0) {
    const warnLines = staleWarnings.map(
      (w) =>
        `- **${w.status}** \`${w.rel_path}\` (node \`${w.node_id}\`) expected \`${w.expected_sha256.slice(0, 12)}\``
    );
    const warnHeader = "## File-Anchor Staleness Warnings";
    const warnTokens = estimateTokens([warnHeader, ...warnLines].join("\n"));
    if (runningTokens + warnTokens <= budget) {
      runningTokens += warnTokens;
      sectionOutputs.push(warnHeader, ...warnLines, "");
    }
  }

  const renderedMarkdown = sectionOutputs.join("\n").trim();
  const estimatedTokens = estimateTokens(renderedMarkdown);
  const utilizationPct = Math.min(100, Math.round((estimatedTokens / budget) * 1000) / 10);
  const capsuleId = `cap_${fnv1aHex(`${options.event}|${budget}|${includedNodeIds.join(",")}`)}`;

  return {
    capsuleId,
    event: options.event,
    tokenBudget: budget,
    estimatedTokens,
    utilizationPct,
    truncatedCount,
    includedNodeIds,
    blockedGhostCount,
    staleWarnings,
    renderedMarkdown,
    capsuleJson: {
      capsule_id: capsuleId,
      event: options.event,
      token_budget: budget,
      estimated_tokens: estimatedTokens,
      truncated_count: truncatedCount,
      blocked_ghost_count: blockedGhostCount,
      sections: packedSections,
      stale_warnings: staleWarnings.map((w) => ({
        node_id: w.node_id,
        rel_path: w.rel_path,
        status: w.status
      }))
    }
  };
}

export function compileMigrationPack(
  snapshot: WorkspaceSnapshot,
  options: MigrationOptions
): CompiledMigration {
  const sourceNorm = options.sourceProvider.trim().toLowerCase();
  const targetLabel = formatProviderLabel(options.targetProvider);

  let skippedQuarantined = 0;
  let skippedStale = 0;
  let staleWarningCount = 0;
  const exportedNodes: Array<{ node: MemoryNode; freshness: NodeFreshness }> = [];

  for (const node of snapshot.nodes) {
    if (sourceNorm !== "all" && node.provider.toLowerCase() !== sourceNorm) {
      continue;
    }
    if (options.scopeFilter !== "all" && node.scope !== options.scopeFilter) {
      continue;
    }

    const isGhost = node.status === "quarantined" || node.category === "ghost_artifact";
    if (options.enforceGhostScrubber && isGhost) {
      skippedQuarantined += 1;
      continue;
    }

    const freshness = getNodeFreshness(node, snapshot.anchors);
    if (freshness === "STALE" || freshness === "MISSING") {
      if (options.excludeStale) {
        skippedStale += 1;
        continue;
      }
      staleWarningCount += 1;
    }

    exportedNodes.push({ node, freshness });
  }

  let payloadText = "";
  if (options.targetProvider === "claude" || options.targetProvider === "claude_code") {
    const lines = [
      `<recallweft_memory target="${options.targetProvider}" scope="${options.scopeFilter}" ghosts_blocked="${skippedQuarantined}">`,
      ...exportedNodes.map(
        ({ node, freshness }) =>
          `  <memory id="${node.node_id}" scope="${node.scope}" category="${node.category}" freshness="${freshness}">${node.content}</memory>`
      ),
      "</recallweft_memory>"
    ];
    payloadText = lines.join("\n");
  } else if (options.targetProvider === "chatgpt") {
    const lines = [
      `# ChatGPT Portable Memory Pack (scope: ${options.scopeFilter})`,
      `# Scrubbed ghosts blocked: ${skippedQuarantined} | Stale warnings: ${staleWarningCount}`,
      "",
      "## Saved Preferences & Project Rules",
      ...exportedNodes.map(
        ({ node, freshness }) =>
          `- [${node.scope.toUpperCase()} | ${formatCategoryLabel(node.category)} | ${freshness}] ${node.content}`
      )
    ];
    payloadText = lines.join("\n");
  } else if (options.targetProvider === "gemini") {
    const lines = [
      `## Gemini Saved Info & Workspace Grounding (${options.scopeFilter})`,
      ...exportedNodes.map(
        ({ node, freshness }) =>
          `* (${node.scope}, ${freshness}) ${node.title}: ${node.content}`
      )
    ];
    payloadText = lines.join("\n");
  } else if (options.targetProvider === "grok") {
    const lines = [
      `[Grok Portable Directives | Scope=${options.scopeFilter} | GhostsScrubbed=${skippedQuarantined}]`,
      ...exportedNodes.map(
        ({ node, freshness }) => `- (${node.category}/${freshness}) ${node.content}`
      )
    ];
    payloadText = lines.join("\n");
  } else {
    const lines = [
      `# RecallWeft Portable Memory Export -> ${targetLabel}`,
      `- Source Filter: ${formatProviderLabel(options.sourceProvider)} | Scope: ${options.scopeFilter}`,
      `- Exported: ${exportedNodes.length} | Ghosts Blocked: ${skippedQuarantined} | Stale Warnings: ${staleWarningCount}`,
      "",
      ...exportedNodes.map(
        ({ node, freshness }) =>
          `- **${node.title}** (\`${node.node_id}\`, ${node.scope}, ${freshness}): ${node.content}`
      )
    ];
    payloadText = lines.join("\n");
  }

  return {
    sourceProvider: options.sourceProvider,
    targetProvider: options.targetProvider,
    scopeFilter: options.scopeFilter,
    exportedCount: exportedNodes.length,
    skippedQuarantined,
    skippedStale,
    staleWarningCount,
    payloadText,
    payloadJson: {
      target_provider: options.targetProvider,
      scope_filter: options.scopeFilter,
      exported_count: exportedNodes.length,
      skipped_quarantined: skippedQuarantined,
      skipped_stale: skippedStale,
      stale_warning_count: staleWarningCount,
      memories: exportedNodes.map(({ node, freshness }) => ({
        node_id: node.node_id,
        provider: node.provider,
        scope: node.scope,
        category: node.category,
        freshness,
        title: node.title,
        content: node.content,
        rationale: node.rationale,
        file_refs: node.file_refs
      }))
    }
  };
}

export function computeKpis(
  snapshot: WorkspaceSnapshot,
  tokenBudget: number,
  estimatedTokens: number
): DashboardKpis {
  const nonGhostNodes = snapshot.nodes.filter(
    (node) => node.status !== "quarantined" && node.category !== "ghost_artifact"
  );
  const globalMemories = nonGhostNodes.filter((node) => node.scope === "global").length;
  const projectMemories = nonGhostNodes.filter((node) => node.scope === "project").length;
  const quarantinedFindings = snapshot.findings.filter((item) => item.quarantined).length;
  const quarantinedNodes = snapshot.nodes.filter(
    (node) => node.status === "quarantined" || node.category === "ghost_artifact"
  ).length;
  const staleFileAnchors = snapshot.anchors.filter(
    (anchor) => anchor.status === "STALE" || anchor.status === "MISSING"
  ).length;

  const safeBudget = Math.max(1, tokenBudget);
  const handoffUtilizationPct = Math.min(
    100,
    Math.round((estimatedTokens / safeBudget) * 1000) / 10
  );

  return {
    indexedMemories: nonGhostNodes.length,
    globalMemories,
    projectMemories,
    quarantinedGhosts: Math.max(quarantinedFindings, quarantinedNodes),
    staleFileAnchors,
    handoffTokensUsed: estimatedTokens,
    handoffTokenBudget: tokenBudget,
    handoffUtilizationPct
  };
}

export function normalizeLiveSnapshot(payload: unknown): WorkspaceSnapshot | null {
  if (typeof payload !== "object" || payload === null) {
    return null;
  }
  const obj = payload as Record<string, unknown>;
  if (!Array.isArray(obj.nodes)) {
    return null;
  }
  const nodes: MemoryNode[] = obj.nodes
    .filter((item): item is Record<string, unknown> => typeof item === "object" && item !== null)
    .map((item) => {
      const meta =
        typeof item.metadata === "object" && item.metadata !== null
          ? (item.metadata as Record<string, unknown>)
          : {};
      const modelVal =
        typeof item.model === "string" && item.model
          ? item.model
          : typeof meta.model === "string" && meta.model
            ? meta.model
            : String(item.category ?? "local");
      const timestampStr = String(item.timestamp ?? "");
      return {
        node_id: String(item.node_id ?? ""),
        provider: String(item.provider ?? "json"),
        model: modelVal,
        scope: item.scope === "global" ? "global" : "project",
        category: (typeof item.category === "string" ? item.category : "fact") as MemoryCategory,
        topic_key: String(item.topic_key ?? "general"),
        title: String(item.title ?? item.topic_key ?? "Memory Node"),
        content: String(item.content ?? ""),
        rationale: String(item.rationale ?? ""),
        timestamp: timestampStr,
        relative_age: String(item.relative_age ?? (timestampStr ? timestampStr.slice(0, 10) : "recent")),
        source_thread: String(item.source_thread ?? ""),
        status: String(item.status ?? "active"),
        confidence: typeof item.confidence === "number" ? item.confidence : 0.85,
        file_refs: Array.isArray(item.file_refs) ? item.file_refs.map((r) => String(r)) : [],
        line_range: String(item.line_range ?? "N/A"),
        metadata: {}
      };
    });

  const edges: MemoryEdge[] = Array.isArray(obj.edges)
    ? obj.edges
        .filter((e): e is Record<string, unknown> => typeof e === "object" && e !== null)
        .map((e) => ({
          edge_id: String(e.edge_id ?? ""),
          source_id: String(e.source_id ?? ""),
          target_id: String(e.target_id ?? ""),
          relation: (typeof e.relation === "string" ? e.relation : "supports") as EdgeRelation,
          reason: String(e.reason ?? ""),
          created_at: String(e.created_at ?? "")
        }))
    : [];

  const anchors: FileAnchor[] = Array.isArray(obj.anchors)
    ? obj.anchors
        .filter((a): a is Record<string, unknown> => typeof a === "object" && a !== null)
        .map((a) => ({
          anchor_id: String(a.anchor_id ?? ""),
          node_id: String(a.node_id ?? ""),
          rel_path: String(a.rel_path ?? ""),
          expected_sha256: String(a.expected_sha256 ?? ""),
          actual_sha256: a.actual_sha256 === null ? null : String(a.actual_sha256 ?? ""),
          status: (a.status === "STALE" || a.status === "MISSING" ? a.status : "FRESH") as AnchorStatus,
          checked_at: String(a.checked_at ?? "")
        }))
    : [];

  const rawFindings = Array.isArray(obj.findings)
    ? obj.findings
    : Array.isArray(obj.quarantine)
      ? obj.quarantine
      : [];

  const findings: AuditFinding[] = rawFindings
    .filter((f): f is Record<string, unknown> => typeof f === "object" && f !== null)
    .map((f) => ({
      finding_id: String(f.finding_id ?? ""),
      rule: String(f.rule ?? "audit_rule"),
      category: String(f.category ?? "secret_leak"),
      severity: (typeof f.severity === "string" ? f.severity : "HIGH") as AuditSeverity,
      raw_preview_redacted: String(f.raw_preview_redacted ?? f.redacted_excerpt ?? ""),
      redacted_excerpt: String(f.redacted_excerpt ?? ""),
      source_provider: String(f.source_provider ?? "unknown"),
      source_thread: String(f.source_thread ?? ""),
      quarantined: typeof f.quarantined === "boolean" ? f.quarantined : true,
      created_at: String(f.created_at ?? "")
    }));

  return {
    version: typeof obj.version === "string" ? obj.version : "0.1.0",
    nodes,
    edges,
    anchors,
    findings,
    default_budget: typeof obj.default_budget === "number" ? obj.default_budget : 8000
  };
}
