import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { isLiveMode } from "../recallweft/web_ui/app.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const WEB_UI_DIR = path.join(REPO_ROOT, "recallweft", "web_ui");

function readUtf8(relPath) {
  return fs.readFileSync(path.join(REPO_ROOT, relPath), "utf-8");
}

test("HTML has zero external CDNs, unique IDs, and required 4-tab workbench contract", () => {
  const html = readUtf8("recallweft/web_ui/index.html");

  assert.equal(/https?:\/\/|\/\/cdn\./i.test(html), false, "HTML must not load external CDNs");

  const idMatches = [...html.matchAll(/\bid\s*=\s*["']([^"']+)["']/g)].map((m) => m[1]);
  const seenIds = new Set();
  const duplicates = [];
  for (const id of idMatches) {
    if (seenIds.has(id)) {
      duplicates.push(id);
    }
    seenIds.add(id);
  }
  assert.deepEqual(duplicates, [], `Duplicate DOM IDs found: ${duplicates.join(", ")}`);

  const expectedTabs = ["graph", "ghosts", "handoff", "migrate"];
  for (const tabId of expectedTabs) {
    const tabRegex = new RegExp(`role=["']tab["'][^>]*data-view-target=["']${tabId}["']`);
    assert.ok(tabRegex.test(html), `Missing visible tab trigger for '${tabId}'`);

    const panelRegex = new RegExp(`data-view-panel=["']${tabId}["']`);
    assert.ok(panelRegex.test(html), `Missing panel container for '${tabId}'`);
  }

  assert.equal(
    /<meta\s+name=["']recallweft-live["']\s+content=["']1["']/i.test(html),
    false,
    "Static index.html must default to offline demo mode without live meta tag"
  );
});

test("CSS enforces [hidden] display:none, dark workbench palette, and mobile overflow guards", () => {
  const css = readUtf8("recallweft/web_ui/styles.css");

  assert.equal(/https?:\/\/|@import/i.test(css), false, "CSS must not fetch remote fonts/styles");
  assert.ok(/\[hidden\]\s*\{[^}]*display:\s*none\s*!important/i.test(css));
  assert.ok(css.includes("#0b1016"));
  assert.ok(css.includes("#121923"));
  assert.ok(css.includes("#38bdf8"));
  assert.ok(css.includes("min-width: 0"));
  assert.ok(css.includes("overflow-wrap: anywhere"));
});

test("Static-first live detection only activates on ?live=1 or live meta flag", () => {
  const fakeDocWithoutMeta = {
    querySelector: () => null
  };
  const fakeDocWithMeta = {
    querySelector: (selector) =>
      selector.includes("recallweft-live")
        ? { getAttribute: (name) => (name === "content" ? "1" : null) }
        : null
  };

  assert.equal(isLiveMode("", fakeDocWithoutMeta), false);
  assert.equal(isLiveMode("?tab=ghosts", fakeDocWithoutMeta), false);
  assert.equal(isLiveMode("?live=1", fakeDocWithoutMeta), true);
  assert.equal(isLiveMode("", fakeDocWithMeta), true);
});

test("All generated TS, JS, HTML, CSS, and test files pass attribution and SAST hygiene checks", () => {
  const filesToCheck = [
    "package.json",
    "tsconfig.json",
    "eslint.config.mjs",
    "src_ts/memory_engine.ts",
    "src_ts/app.ts",
    "recallweft/web_ui/index.html",
    "recallweft/web_ui/styles.css",
    "recallweft/web_ui/memory_engine.js",
    "recallweft/web_ui/app.js",
    "tests_js/memory_engine.test.mjs",
    "tests_js/ui_contract.test.mjs"
  ];

  const forbiddenWord = ["anti", "gravity"].join("");
  const forbiddenEval = new RegExp(["\\b(?:", "ev", "al\\s*\\(|new\\s+Fun", "ction\\s*\\()"].join(""));

  for (const rel of filesToCheck) {
    const abs = path.join(REPO_ROOT, rel);
    assert.ok(fs.existsSync(abs), `Required file missing: ${rel}`);
    const content = fs.readFileSync(abs, "utf-8");
    assert.equal(
      content.toLowerCase().includes(forbiddenWord),
      false,
      `Forbidden attribution word found in ${rel}`
    );
    assert.equal(forbiddenEval.test(content), false, `Unsafe dynamic execution found in ${rel}`);
  }

  assert.ok(fs.existsSync(path.join(WEB_UI_DIR, "memory_engine.js")));
  assert.ok(fs.existsSync(path.join(WEB_UI_DIR, "app.js")));
});
