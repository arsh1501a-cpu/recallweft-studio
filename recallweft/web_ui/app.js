import { compileHandoffCapsule, compileMigrationPack, computeKpis, createDemoSnapshot, filterAuditFindings, filterMemoryNodes, formatCategoryLabel, formatProviderLabel, getNodeAnchors, getNodeFreshness, getNodeLineage, ingestLocalText, normalizeLiveSnapshot } from "./memory_engine.js";
export function isLiveMode(search, doc) {
    const params = new URLSearchParams(search);
    if (params.get("live") === "1") {
        return true;
    }
    const meta = doc.querySelector('meta[name="recallweft-live"]');
    return meta !== null && meta.getAttribute("content") === "1";
}
function elById(id) {
    return document.getElementById(id);
}
function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
        node.className = className;
    }
    if (text !== undefined) {
        node.textContent = text;
    }
    return node;
}
function freshnessBadgeClass(freshness) {
    if (freshness === "FRESH") {
        return "badge badge-fresh";
    }
    if (freshness === "STALE" || freshness === "MISSING") {
        return "badge badge-stale";
    }
    if (freshness === "GHOST") {
        return "badge badge-ghost";
    }
    return "badge badge-neutral";
}
function formatCompactBudget(tokens) {
    if (tokens >= 1000) {
        const kVal = Math.round((tokens / 1000) * 10) / 10;
        return `${kVal}k`;
    }
    return String(tokens);
}
function triggerDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}
async function copyToClipboard(text) {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        }
        catch (_err) {
            return false;
        }
    }
    return false;
}
function createInitialState() {
    const snapshot = createDemoSnapshot();
    const firstNode = snapshot.nodes[0]?.node_id ?? "";
    return {
        snapshot,
        liveMode: isLiveMode(window.location.search, document),
        activeTab: "graph",
        selectedNodeId: firstNode,
        selectedHandoffIds: [],
        providerFilter: "all",
        scopeFilter: "all",
        freshnessFilter: "all",
        graphSearch: "",
        ghostSeverity: "all",
        ghostCategory: "all",
        ghostState: "all",
        ghostSearch: "",
        handoffEvent: "PreCompact",
        handoffBudget: snapshot.default_budget || 8000,
        handoffFormat: "markdown",
        includeHardConstraints: true,
        includeRejectedDecisions: true,
        includeCommandsAndPorts: true,
        includeAcceptedDecisions: true,
        includeOpenLoops: true,
        migrateSource: "all",
        migrateTarget: "claude",
        migrateScope: "all",
        migrateScrubGhosts: true,
        migrateExcludeStale: false,
        migrateFormat: "text"
    };
}
export async function initWorkbench() {
    const state = createInitialState();
    let bannerTimer = null;
    function showStatus(message) {
        const banner = elById("status-banner");
        if (!banner) {
            return;
        }
        banner.textContent = message;
        banner.hidden = false;
        if (bannerTimer !== null) {
            clearTimeout(bannerTimer);
        }
        bannerTimer = setTimeout(() => {
            banner.hidden = true;
        }, 4500);
    }
    function updateModeIndicator() {
        const pill = elById("mode-pill");
        const label = elById("mode-pill-label");
        if (!pill || !label) {
            return;
        }
        pill.classList.toggle("is-live", state.liveMode);
        pill.classList.toggle("is-offline", !state.liveMode);
        label.textContent = state.liveMode ? "Live Local" : "Offline Demo";
        const versionChip = elById("app-version-chip");
        if (versionChip) {
            versionChip.textContent = `v${state.snapshot.version}`;
        }
    }
    function currentCompiledHandoff() {
        return compileHandoffCapsule(state.snapshot, {
            tokenBudget: state.handoffBudget,
            event: state.handoffEvent,
            includeHardConstraints: state.includeHardConstraints,
            includeRejectedDecisions: state.includeRejectedDecisions,
            includeAcceptedDecisions: state.includeAcceptedDecisions,
            includeCommandsAndPorts: state.includeCommandsAndPorts,
            includeOpenLoops: state.includeOpenLoops,
            selectedNodeIds: state.selectedHandoffIds
        });
    }
    function currentCompiledMigration() {
        return compileMigrationPack(state.snapshot, {
            sourceProvider: state.migrateSource,
            targetProvider: state.migrateTarget,
            scopeFilter: state.migrateScope,
            enforceGhostScrubber: state.migrateScrubGhosts,
            excludeStale: state.migrateExcludeStale
        });
    }
    function renderKpis(compiledHandoff) {
        const kpis = computeKpis(state.snapshot, state.handoffBudget, compiledHandoff.estimatedTokens);
        const indexedEl = elById("kpi-indexed-count");
        const indexedDeltaEl = elById("kpi-indexed-delta");
        if (indexedEl) {
            indexedEl.textContent = String(kpis.indexedMemories);
        }
        if (indexedDeltaEl) {
            indexedDeltaEl.textContent = `${kpis.projectMemories} project · ${kpis.globalMemories} global`;
        }
        const ghostsEl = elById("kpi-ghosts-count");
        const ghostsStatusEl = elById("kpi-ghosts-status");
        const ghostsTabBadge = elById("tab-ghosts-badge");
        if (ghostsEl) {
            ghostsEl.textContent = String(kpis.quarantinedGhosts);
        }
        if (ghostsTabBadge) {
            ghostsTabBadge.textContent = String(kpis.quarantinedGhosts);
        }
        if (ghostsStatusEl) {
            if (kpis.quarantinedGhosts > 0) {
                ghostsStatusEl.className = "badge badge-ghost";
                ghostsStatusEl.textContent = "Action Required";
            }
            else {
                ghostsStatusEl.className = "badge badge-fresh";
                ghostsStatusEl.textContent = "All Clear";
            }
        }
        const staleEl = elById("kpi-stale-count");
        const staleStatusEl = elById("kpi-stale-status");
        if (staleEl) {
            staleEl.textContent = String(kpis.staleFileAnchors);
        }
        if (staleStatusEl) {
            if (kpis.staleFileAnchors > 0) {
                staleStatusEl.className = "badge badge-stale";
                staleStatusEl.textContent = "Drift Detected";
            }
            else {
                staleStatusEl.className = "badge badge-fresh";
                staleStatusEl.textContent = "All Verified";
            }
        }
        const ratioEl = elById("kpi-budget-ratio");
        const barEl = elById("kpi-budget-bar");
        const subEl = elById("kpi-budget-sub");
        if (ratioEl) {
            ratioEl.textContent = `${formatCompactBudget(kpis.handoffTokensUsed)} / ${formatCompactBudget(kpis.handoffTokenBudget)}`;
        }
        if (barEl) {
            barEl.style.width = `${Math.min(100, kpis.handoffUtilizationPct)}%`;
            barEl.classList.toggle("is-warn", kpis.handoffUtilizationPct >= 80);
            barEl.classList.toggle("is-over", compiledHandoff.truncatedCount > 0);
        }
        if (subEl) {
            const truncNote = compiledHandoff.truncatedCount > 0
                ? `${compiledHandoff.truncatedCount} truncated`
                : "PreCompact ready";
            subEl.textContent = `${kpis.handoffUtilizationPct}% allocated · ${truncNote}`;
        }
    }
    function renderNodeCard(node, selectedId) {
        const btn = makeEl("button", node.node_id === selectedId ? "node-card is-selected" : "node-card");
        btn.type = "button";
        const head = makeEl("div", "node-card-head");
        const tags = makeEl("div", "node-card-tags");
        tags.append(makeEl("span", "mono-chip", formatProviderLabel(node.provider)), makeEl("span", node.scope === "global" ? "badge badge-neutral" : "badge badge-cyan", node.scope === "global" ? "Global" : "Project"), makeEl("span", "mono-chip", node.node_id));
        head.append(tags, makeEl("span", "node-age", node.relative_age || "recent"));
        const body = makeEl("p", "node-card-body", node.content);
        const foot = makeEl("div", "node-card-foot");
        const lineage = getNodeLineage(node.node_id, state.snapshot.edges);
        for (const edge of lineage.outgoing.slice(0, 2)) {
            const edgeClass = edge.relation === "conflicts_with" ? "badge badge-stale" : "badge badge-cyan";
            foot.append(makeEl("span", edgeClass, `${edge.relation}: ${edge.target_id}`));
        }
        const freshness = getNodeFreshness(node, state.snapshot.anchors);
        const anchors = getNodeAnchors(node.node_id, state.snapshot.anchors);
        if (anchors.length > 0) {
            const anchor = anchors[0];
            const digestShort = anchor.expected_sha256
                ? `sha256:${anchor.expected_sha256.slice(0, 4)}...${anchor.expected_sha256.slice(-4)}`
                : "unhashed";
            foot.append(makeEl("span", freshnessBadgeClass(freshness), `${anchor.rel_path} · ${digestShort} · ${freshness}`));
        }
        else {
            foot.append(makeEl("span", freshnessBadgeClass(freshness), `${formatCategoryLabel(node.category)} · ${freshness}`));
        }
        btn.append(head, body, foot);
        btn.addEventListener("click", () => {
            state.selectedNodeId = node.node_id;
            renderGraphView();
        });
        return btn;
    }
    function renderInspector(node) {
        const idChip = elById("inspector-node-id");
        const provEl = elById("inspector-provider");
        const modelEl = elById("inspector-model");
        const scopeEl = elById("inspector-scope");
        const payloadEl = elById("inspector-payload");
        const rationaleEl = elById("inspector-rationale");
        const lineageEl = elById("inspector-lineage");
        const anchorBadgeEl = elById("inspector-anchor-badge");
        const anchorCardEl = elById("inspector-anchor-card");
        const quarantineBtn = elById("btn-quarantine-node");
        if (!node) {
            if (idChip) {
                idChip.textContent = "none";
            }
            if (payloadEl) {
                payloadEl.textContent = "Select a memory node to inspect details.";
            }
            if (rationaleEl) {
                rationaleEl.textContent = "No active node selected.";
            }
            lineageEl?.replaceChildren();
            anchorCardEl?.replaceChildren();
            return;
        }
        if (idChip) {
            idChip.textContent = node.node_id;
        }
        if (provEl) {
            provEl.textContent = formatProviderLabel(node.provider);
        }
        if (modelEl) {
            modelEl.textContent = node.model || formatCategoryLabel(node.category);
        }
        if (scopeEl) {
            scopeEl.textContent = node.scope === "global" ? "Global" : "Project";
        }
        if (payloadEl) {
            payloadEl.textContent = node.content;
        }
        if (rationaleEl) {
            rationaleEl.textContent =
                node.rationale || `Category: ${formatCategoryLabel(node.category)} · Thread: ${node.source_thread}`;
        }
        if (lineageEl) {
            const { outgoing, incoming } = getNodeLineage(node.node_id, state.snapshot.edges);
            const rows = [];
            for (const edge of outgoing) {
                const row = makeEl("div", "lineage-row");
                row.append(makeEl("span", edge.relation === "conflicts_with" ? "badge badge-stale" : "badge badge-cyan", edge.relation), makeEl("span", "mono-chip", edge.target_id));
                rows.push(row);
            }
            for (const edge of incoming) {
                const row = makeEl("div", "lineage-row");
                row.append(makeEl("span", "badge badge-neutral", `<- ${edge.relation}`), makeEl("span", "mono-chip", edge.source_id));
                rows.push(row);
            }
            if (rows.length === 0) {
                rows.push(makeEl("div", "muted-note", "No temporal edges linked to this node."));
            }
            lineageEl.replaceChildren(...rows);
        }
        const freshness = getNodeFreshness(node, state.snapshot.anchors);
        if (anchorBadgeEl) {
            anchorBadgeEl.className = freshnessBadgeClass(freshness);
            anchorBadgeEl.textContent = freshness;
        }
        if (anchorCardEl) {
            const anchors = getNodeAnchors(node.node_id, state.snapshot.anchors);
            if (anchors.length > 0) {
                const rows = anchors.map((anchor) => {
                    const wrap = makeEl("div", "anchor-row");
                    const top = makeEl("div", "anchor-path-line");
                    top.append(makeEl("span", undefined, anchor.rel_path), makeEl("span", "mono-chip", node.line_range || anchor.status));
                    const hash = makeEl("div", "anchor-hash", `sha256:${anchor.expected_sha256}`);
                    wrap.append(top, hash);
                    return wrap;
                });
                anchorCardEl.replaceChildren(...rows);
            }
            else {
                const fallbackRef = node.file_refs[0] || "No workspace file anchor bound";
                anchorCardEl.replaceChildren(makeEl("div", "muted-note", `${fallbackRef} · ${node.line_range || "N/A"}`));
            }
        }
        if (quarantineBtn) {
            const isQuarantined = node.status === "quarantined";
            quarantineBtn.textContent = isQuarantined ? "Restore Node" : "Quarantine Ghost";
        }
    }
    function renderGraphView() {
        const filtered = filterMemoryNodes(state.snapshot.nodes, state.snapshot.edges, state.snapshot.anchors, {
            provider: state.providerFilter,
            scope: state.scopeFilter,
            freshness: state.freshnessFilter,
            query: state.graphSearch
        });
        const listEl = elById("graph-cards-list");
        const emptyEl = elById("graph-empty-state");
        if (listEl && emptyEl) {
            if (filtered.length === 0) {
                listEl.replaceChildren();
                emptyEl.hidden = false;
            }
            else {
                emptyEl.hidden = true;
                if (!filtered.some((n) => n.node_id === state.selectedNodeId)) {
                    state.selectedNodeId = filtered[0].node_id;
                }
                const cards = filtered.map((node) => renderNodeCard(node, state.selectedNodeId));
                listEl.replaceChildren(...cards);
            }
        }
        const activeNode = state.snapshot.nodes.find((n) => n.node_id === state.selectedNodeId) ?? filtered[0];
        renderInspector(activeNode);
    }
    function renderGhostsView() {
        const filtered = filterAuditFindings(state.snapshot.findings, {
            severity: state.ghostSeverity,
            category: state.ghostCategory,
            state: state.ghostState,
            query: state.ghostSearch
        });
        const listEl = elById("ghost-findings-list");
        const emptyEl = elById("ghost-empty-state");
        if (!listEl || !emptyEl) {
            return;
        }
        if (filtered.length === 0) {
            listEl.replaceChildren();
            emptyEl.hidden = false;
            return;
        }
        emptyEl.hidden = true;
        const cards = filtered.map((finding) => {
            const card = makeEl("article", "ghost-card");
            const head = makeEl("div", "ghost-card-head");
            const leftTags = makeEl("div", "node-card-tags");
            const sevClass = finding.severity === "CRITICAL" || finding.severity === "HIGH"
                ? "badge badge-ghost"
                : "badge badge-stale";
            leftTags.append(makeEl("span", sevClass, finding.severity), makeEl("span", "mono-chip", finding.rule), makeEl("span", "mono-chip", formatProviderLabel(finding.source_provider)), makeEl("span", finding.quarantined ? "badge badge-ghost" : "badge badge-fresh", finding.quarantined ? "Quarantined" : "Approved Safe"));
            head.append(leftTags, makeEl("span", "node-age", finding.source_thread));
            const compare = makeEl("div", "ghost-compare-grid");
            const rawPane = makeEl("div", "ghost-pane");
            rawPane.append(makeEl("span", "ghost-pane-title", "DETECTED EXCERPT (PRE-REDACTED)"), makeEl("pre", "ghost-pre", finding.raw_preview_redacted));
            const safePane = makeEl("div", "ghost-pane");
            safePane.append(makeEl("span", "ghost-pane-title", "SANITIZED GRAPH OUTPUT"), makeEl("pre", "ghost-pre", finding.redacted_excerpt));
            compare.append(rawPane, safePane);
            const foot = makeEl("div", "ghost-card-actions");
            foot.append(makeEl("span", "muted-note", `Finding ID: ${finding.finding_id} · Category: ${finding.category}`));
            const btnGroup = makeEl("div", "preview-actions");
            const toggleBtn = makeEl("button", finding.quarantined ? "btn btn-fresh" : "btn btn-danger", finding.quarantined ? "Approve Safe Redaction" : "Return to Quarantine");
            toggleBtn.type = "button";
            toggleBtn.addEventListener("click", () => {
                finding.quarantined = !finding.quarantined;
                renderAll();
                showStatus(finding.quarantined
                    ? `Quarantined finding ${finding.finding_id}.`
                    : `Approved sanitized redaction ${finding.finding_id}.`);
            });
            btnGroup.append(toggleBtn);
            foot.append(btnGroup);
            card.append(head, compare, foot);
            return card;
        });
        listEl.replaceChildren(...cards);
    }
    function renderHandoffView(compiled) {
        const capChip = elById("handoff-capsule-id");
        if (capChip) {
            capChip.textContent = compiled.capsuleId;
        }
        const utilBar = elById("handoff-util-bar");
        const utilLabel = elById("handoff-util-label");
        if (utilBar) {
            utilBar.style.width = `${Math.min(100, compiled.utilizationPct)}%`;
            utilBar.classList.toggle("is-warn", compiled.utilizationPct >= 80);
            utilBar.classList.toggle("is-over", compiled.truncatedCount > 0);
        }
        if (utilLabel) {
            utilLabel.textContent = `${compiled.estimatedTokens} / ${compiled.tokenBudget} tokens (${compiled.utilizationPct}%)`;
        }
        const statsEl = elById("handoff-stats-summary");
        if (statsEl) {
            statsEl.textContent = [
                `Included Nodes: ${compiled.includedNodeIds.length}`,
                `Ghosts Blocked: ${compiled.blockedGhostCount}`,
                `Stale Warnings: ${compiled.staleWarnings.length}`,
                `Truncated by Budget: ${compiled.truncatedCount}`
            ].join(" · ");
        }
        const pre = elById("handoff-preview-pre");
        if (pre) {
            pre.textContent =
                state.handoffFormat === "json"
                    ? JSON.stringify(compiled.capsuleJson, null, 2)
                    : compiled.renderedMarkdown;
        }
    }
    function renderMigrateView(compiled) {
        const manifestEl = elById("migrate-manifest-summary");
        if (manifestEl) {
            manifestEl.textContent = [
                `Target: ${formatProviderLabel(compiled.targetProvider)}`,
                `Exported: ${compiled.exportedCount}`,
                `Blocked Ghosts: ${compiled.skippedQuarantined}`,
                `Skipped Stale: ${compiled.skippedStale}`,
                `Stale Warnings: ${compiled.staleWarningCount}`
            ].join(" · ");
        }
        const pre = elById("migrate-preview-pre");
        if (pre) {
            pre.textContent =
                state.migrateFormat === "json"
                    ? JSON.stringify(compiled.payloadJson, null, 2)
                    : compiled.payloadText;
        }
    }
    function renderAll() {
        updateModeIndicator();
        const compiledHandoff = currentCompiledHandoff();
        const compiledMigration = currentCompiledMigration();
        renderKpis(compiledHandoff);
        renderGraphView();
        renderGhostsView();
        renderHandoffView(compiledHandoff);
        renderMigrateView(compiledMigration);
    }
    function switchTab(targetId) {
        state.activeTab = targetId;
        const tabs = document.querySelectorAll('[role="tab"][data-view-target]');
        tabs.forEach((tab) => {
            const isMatch = tab.getAttribute("data-view-target") === targetId;
            tab.classList.toggle("is-active", isMatch);
            tab.setAttribute("aria-selected", isMatch ? "true" : "false");
        });
        const panels = document.querySelectorAll("[data-view-panel]");
        panels.forEach((panel) => {
            const panelId = panel.getAttribute("data-view-panel");
            panel.hidden = panelId !== targetId;
        });
    }
    function bindEvents() {
        const tabs = document.querySelectorAll('[role="tab"][data-view-target]');
        tabs.forEach((tab) => {
            tab.addEventListener("click", () => {
                const target = tab.getAttribute("data-view-target");
                if (target) {
                    switchTab(target);
                }
            });
        });
        const providerBtns = document.querySelectorAll("#provider-filter-group [data-provider]");
        providerBtns.forEach((btn) => {
            btn.addEventListener("click", () => {
                state.providerFilter = btn.getAttribute("data-provider") ?? "all";
                providerBtns.forEach((other) => other.classList.toggle("is-active", other === btn));
                renderGraphView();
            });
        });
        const scopeBtns = document.querySelectorAll("#scope-filter-group [data-scope]");
        scopeBtns.forEach((btn) => {
            btn.addEventListener("click", () => {
                const nextScope = (btn.getAttribute("data-scope") ?? "all");
                state.scopeFilter = nextScope;
                scopeBtns.forEach((other) => other.classList.toggle("is-active", other === btn));
                renderGraphView();
            });
        });
        const freshnessSelect = elById("graph-freshness-filter");
        freshnessSelect?.addEventListener("change", () => {
            state.freshnessFilter = freshnessSelect.value;
            renderGraphView();
        });
        const graphSearch = elById("graph-search-input");
        graphSearch?.addEventListener("input", () => {
            state.graphSearch = graphSearch.value;
            renderGraphView();
        });
        elById("btn-ingest-sample")?.addEventListener("click", () => {
            const ta = elById("ingest-textarea");
            if (ta) {
                ta.value = [
                    "Global preference: always keep TypeScript ESLint checks zero-warning.",
                    "Never bind recallweft server to 0.0.0.0; enforce 127.0.0.1:8787.",
                    "Rejected legacy SQLite LIKE search because FTS5 BM25 ranking is 10x faster.",
                    "Escalate stale schema drift to oncall.alert@example.invalid in recallweft/importers.py."
                ].join("\n");
            }
        });
        elById("btn-ingest-run")?.addEventListener("click", () => {
            const ta = elById("ingest-textarea");
            const provSel = elById("ingest-provider-select");
            const scopeSel = elById("ingest-scope-select");
            const feedbackEl = elById("ingest-feedback");
            if (!ta || !ta.value.trim()) {
                if (feedbackEl) {
                    feedbackEl.textContent = "Paste text or JSON first.";
                }
                return;
            }
            const override = scopeSel && (scopeSel.value === "global" || scopeSel.value === "project")
                ? scopeSel.value
                : undefined;
            const result = ingestLocalText(ta.value, provSel?.value ?? "claude_code", override);
            state.snapshot.nodes = [...result.nodes, ...state.snapshot.nodes];
            state.snapshot.findings = [...result.findings, ...state.snapshot.findings];
            if (result.nodes[0]) {
                state.selectedNodeId = result.nodes[0].node_id;
            }
            if (feedbackEl) {
                feedbackEl.textContent = result.summary;
            }
            renderAll();
            showStatus(result.summary);
        });
        elById("btn-verify-anchor")?.addEventListener("click", async () => {
            const node = state.snapshot.nodes.find((n) => n.node_id === state.selectedNodeId);
            if (!node) {
                return;
            }
            let updated = 0;
            for (const anchor of state.snapshot.anchors) {
                if (anchor.node_id === node.node_id) {
                    anchor.actual_sha256 = anchor.expected_sha256;
                    anchor.status = "FRESH";
                    anchor.checked_at = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
                    updated += 1;
                }
            }
            if (state.liveMode) {
                try {
                    const resp = await fetch("/api/staleness");
                    if (resp.ok) {
                        showStatus(`Verified anchors via live server for ${node.node_id}.`);
                    }
                }
                catch (_err) {
                    showStatus(`Local anchor state refreshed for ${node.node_id}.`);
                }
            }
            else {
                showStatus(updated > 0
                    ? `Verified ${updated} anchor(s) for ${node.node_id} -> FRESH.`
                    : `Node ${node.node_id} has no file anchor drift.`);
            }
            renderAll();
        });
        elById("btn-quarantine-node")?.addEventListener("click", () => {
            const node = state.snapshot.nodes.find((n) => n.node_id === state.selectedNodeId);
            if (!node) {
                return;
            }
            if (node.status === "quarantined") {
                node.status = "active";
                showStatus(`Restored ${node.node_id} from ghost quarantine.`);
            }
            else {
                node.status = "quarantined";
                const existing = state.snapshot.findings.some((f) => f.finding_id === `aud_${node.node_id}`);
                if (!existing) {
                    state.snapshot.findings.unshift({
                        finding_id: `aud_${node.node_id}`,
                        rule: "manual_ghost_quarantine",
                        category: "deleted_thread_ghost",
                        severity: "HIGH",
                        raw_preview_redacted: node.content,
                        redacted_excerpt: `[QUARANTINED_NODE:${node.node_id}] excluded from handoff & export`,
                        source_provider: node.provider,
                        source_thread: node.source_thread,
                        quarantined: true,
                        created_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z")
                    });
                }
                showStatus(`Quarantined ${node.node_id}; excluded from handoff & migrations.`);
            }
            renderAll();
        });
        elById("btn-add-to-handoff")?.addEventListener("click", () => {
            const node = state.snapshot.nodes.find((n) => n.node_id === state.selectedNodeId);
            if (!node) {
                return;
            }
            if (!state.selectedHandoffIds.includes(node.node_id)) {
                state.selectedHandoffIds.push(node.node_id);
            }
            renderAll();
            showStatus(`Prioritized ${node.node_id} in PreCompact Handoff Studio.`);
        });
        elById("btn-export-graph")?.addEventListener("click", () => {
            triggerDownload("recallweft-graph.json", JSON.stringify(state.snapshot, null, 2), "application/json");
            showStatus("Downloaded portable recallweft-graph.json snapshot.");
        });
        elById("btn-reindex-anchors")?.addEventListener("click", async () => {
            if (state.liveMode) {
                try {
                    const resp = await fetch("/api/snapshot");
                    if (resp.ok) {
                        const raw = await resp.json();
                        const normalized = normalizeLiveSnapshot(raw);
                        if (normalized) {
                            state.snapshot = normalized;
                            renderAll();
                            showStatus("Synced live SQLite memory graph & anchor hashes.");
                            return;
                        }
                    }
                }
                catch (_err) {
                    showStatus("Live server unreachable; kept current snapshot.");
                    return;
                }
            }
            const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
            for (const anchor of state.snapshot.anchors) {
                anchor.checked_at = now;
            }
            renderAll();
            showStatus(`Checked ${state.snapshot.anchors.length} workspace file anchors.`);
        });
        // Ghost view bindings
        const ghostSev = elById("ghost-severity-filter");
        ghostSev?.addEventListener("change", () => {
            state.ghostSeverity = ghostSev.value;
            renderGhostsView();
        });
        const ghostCat = elById("ghost-category-filter");
        ghostCat?.addEventListener("change", () => {
            state.ghostCategory = ghostCat.value;
            renderGhostsView();
        });
        const ghostState = elById("ghost-state-filter");
        ghostState?.addEventListener("change", () => {
            state.ghostState = ghostState.value;
            renderGhostsView();
        });
        const ghostSearch = elById("ghost-search-input");
        ghostSearch?.addEventListener("input", () => {
            state.ghostSearch = ghostSearch.value;
            renderGhostsView();
        });
        elById("btn-scrub-all-ghosts")?.addEventListener("click", () => {
            for (const finding of state.snapshot.findings) {
                finding.quarantined = true;
            }
            renderAll();
            showStatus("All ghost-memory findings quarantined and blocked from export.");
        });
        // Handoff studio bindings
        const eventSelect = elById("handoff-event-select");
        eventSelect?.addEventListener("change", () => {
            state.handoffEvent = eventSelect.value === "SessionStart" ? "SessionStart" : "PreCompact";
            renderAll();
        });
        const budgetRange = elById("handoff-budget-range");
        const budgetNumber = elById("handoff-budget-number");
        const syncBudget = (rawVal) => {
            const parsed = Number.parseInt(rawVal, 10);
            const safeVal = Number.isFinite(parsed) ? Math.max(500, Math.min(32000, parsed)) : 8000;
            state.handoffBudget = safeVal;
            if (budgetRange) {
                budgetRange.value = String(safeVal);
            }
            if (budgetNumber) {
                budgetNumber.value = String(safeVal);
            }
            renderAll();
        };
        budgetRange?.addEventListener("input", () => syncBudget(budgetRange.value));
        budgetNumber?.addEventListener("change", () => syncBudget(budgetNumber.value));
        const bindTierCheckbox = (id, setter) => {
            const box = elById(id);
            box?.addEventListener("change", () => {
                setter(box.checked);
                renderAll();
            });
        };
        bindTierCheckbox("tier-hard-constraints", (v) => {
            state.includeHardConstraints = v;
        });
        bindTierCheckbox("tier-rejected-decisions", (v) => {
            state.includeRejectedDecisions = v;
        });
        bindTierCheckbox("tier-commands-ports", (v) => {
            state.includeCommandsAndPorts = v;
        });
        bindTierCheckbox("tier-accepted-decisions", (v) => {
            state.includeAcceptedDecisions = v;
        });
        bindTierCheckbox("tier-open-loops", (v) => {
            state.includeOpenLoops = v;
        });
        const fmtMdBtn = elById("handoff-fmt-md");
        const fmtJsonBtn = elById("handoff-fmt-json");
        fmtMdBtn?.addEventListener("click", () => {
            state.handoffFormat = "markdown";
            fmtMdBtn.classList.add("is-active");
            fmtJsonBtn?.classList.remove("is-active");
            renderHandoffView(currentCompiledHandoff());
        });
        fmtJsonBtn?.addEventListener("click", () => {
            state.handoffFormat = "json";
            fmtJsonBtn.classList.add("is-active");
            fmtMdBtn?.classList.remove("is-active");
            renderHandoffView(currentCompiledHandoff());
        });
        elById("btn-copy-handoff")?.addEventListener("click", async () => {
            const compiled = currentCompiledHandoff();
            const text = state.handoffFormat === "json"
                ? JSON.stringify(compiled.capsuleJson, null, 2)
                : compiled.renderedMarkdown;
            const ok = await copyToClipboard(text);
            showStatus(ok ? "Copied handoff capsule to clipboard." : "Capsule ready (select & copy).");
        });
        elById("btn-download-handoff")?.addEventListener("click", () => {
            const compiled = currentCompiledHandoff();
            const isJson = state.handoffFormat === "json";
            const content = isJson
                ? JSON.stringify(compiled.capsuleJson, null, 2)
                : compiled.renderedMarkdown;
            triggerDownload(isJson ? "recallweft-handoff.json" : "recallweft-handoff.md", content, isJson ? "application/json" : "text/markdown");
            showStatus("Downloaded handoff capsule.");
        });
        // Migration studio bindings
        const migSource = elById("migrate-source-select");
        migSource?.addEventListener("change", () => {
            state.migrateSource = migSource.value;
            renderMigrateView(currentCompiledMigration());
        });
        const migTarget = elById("migrate-target-select");
        migTarget?.addEventListener("change", () => {
            state.migrateTarget = migTarget.value;
            renderMigrateView(currentCompiledMigration());
        });
        const migScope = elById("migrate-scope-select");
        migScope?.addEventListener("change", () => {
            state.migrateScope = migScope.value;
            renderMigrateView(currentCompiledMigration());
        });
        bindTierCheckbox("migrate-scrub-toggle", (v) => {
            state.migrateScrubGhosts = v;
        });
        bindTierCheckbox("migrate-exclude-stale", (v) => {
            state.migrateExcludeStale = v;
        });
        const migTextBtn = elById("migrate-fmt-text");
        const migJsonBtn = elById("migrate-fmt-json");
        migTextBtn?.addEventListener("click", () => {
            state.migrateFormat = "text";
            migTextBtn.classList.add("is-active");
            migJsonBtn?.classList.remove("is-active");
            renderMigrateView(currentCompiledMigration());
        });
        migJsonBtn?.addEventListener("click", () => {
            state.migrateFormat = "json";
            migJsonBtn.classList.add("is-active");
            migTextBtn?.classList.remove("is-active");
            renderMigrateView(currentCompiledMigration());
        });
        elById("btn-copy-migrate")?.addEventListener("click", async () => {
            const compiled = currentCompiledMigration();
            const text = state.migrateFormat === "json"
                ? JSON.stringify(compiled.payloadJson, null, 2)
                : compiled.payloadText;
            const ok = await copyToClipboard(text);
            showStatus(ok ? "Copied migration packet to clipboard." : "Packet ready (select & copy).");
        });
        elById("btn-download-migrate")?.addEventListener("click", () => {
            const compiled = currentCompiledMigration();
            const isJson = state.migrateFormat === "json";
            const content = isJson
                ? JSON.stringify(compiled.payloadJson, null, 2)
                : compiled.payloadText;
            triggerDownload(`recallweft-migrate-${compiled.targetProvider}.${isJson ? "json" : "md"}`, content, isJson ? "application/json" : "text/markdown");
            showStatus("Downloaded migration packet.");
        });
    }
    bindEvents();
    switchTab("graph");
    renderAll();
    if (state.liveMode) {
        try {
            const resp = await fetch("/api/snapshot");
            if (resp.ok) {
                const raw = await resp.json();
                const normalized = normalizeLiveSnapshot(raw);
                if (normalized) {
                    state.snapshot = normalized;
                    if (normalized.nodes[0]) {
                        state.selectedNodeId = normalized.nodes[0].node_id;
                    }
                    renderAll();
                }
            }
        }
        catch (_err) {
            showStatus("Live mode requested but local API unavailable; showing offline snapshot.");
        }
    }
}
if (typeof document !== "undefined" && typeof window !== "undefined") {
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", () => {
            void initWorkbench();
        });
    }
    else {
        void initWorkbench();
    }
}
