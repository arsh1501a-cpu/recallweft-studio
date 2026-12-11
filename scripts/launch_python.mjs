import { spawn, spawnSync } from "node:child_process";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = path.resolve(here, "..");

function locatePython() {
  const candidates =
    process.platform === "win32"
      ? [
          { cmd: "python", prefix: [] },
          { cmd: "py", prefix: ["-3"] },
          { cmd: "python3", prefix: [] },
        ]
      : [
          { cmd: "python3", prefix: [] },
          { cmd: "python", prefix: [] },
        ];

  for (const cand of candidates) {
    const probe = spawnSync(cand.cmd, [...cand.prefix, "-c", "import sys"], {
      shell: false,
      stdio: "ignore",
      windowsHide: true,
    });
    if (probe.status === 0) {
      return cand;
    }
  }
  return null;
}

const py = locatePython();
if (!py) {
  process.stderr.write(
    "recallweft-studio: unable to locate a working Python 3 interpreter (tried python3, python, py -3).\n",
  );
  process.exit(1);
}

const env = { ...process.env };
env.PYTHONPATH = env.PYTHONPATH
  ? `${pluginRoot}${path.delimiter}${env.PYTHONPATH}`
  : pluginRoot;

const forwardArgs = process.argv.slice(2);
const child = spawn(py.cmd, [...py.prefix, ...forwardArgs], {
  env,
  stdio: "inherit",
  shell: false,
  windowsHide: true,
});

child.on("error", (err) => {
  process.stderr.write(`recallweft-studio: failed to launch Python: ${err.message}\n`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.exit(1);
  }
  process.exit(code ?? 0);
});
