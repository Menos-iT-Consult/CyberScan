import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

const npmCli = process.env.npm_execpath;
if (!npmCli) {
  console.error("npm did not provide npm_execpath. Start this script with `npm run dev`.");
  process.exit(1);
}

const env = { ...process.env };
const envFile = resolve(process.cwd(), ".env");
if (existsSync(envFile)) {
  for (const line of readFileSync(envFile, "utf8").split(/\r?\n/)) {
    const match = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!match || env[match[1]] !== undefined) continue;
    const value = match[2].replace(/^(['"])(.*)\1$/, "$2").replace(/\s+#.*$/, "");
    env[match[1]] = value;
  }
}

const tasks = [
  ["api", ["run", "dev", "--workspace=@cyberscan/api"]],
  ...(env.REDIS_URL ? [["worker", ["run", "worker:dev", "--workspace=@cyberscan/api"]]] : []),
  ["web", ["run", "dev", "--workspace=@cyberscan/web"]],
];

const children = tasks.map(([name, args]) => {
  const child = spawn(process.execPath, [npmCli, ...args], { stdio: "inherit", env });
  child.on("error", (error) => {
    console.error(`[${name}] failed to start: ${error.message}`);
    shutdown(1);
  });
  child.on("exit", (code) => {
    if (!stopping) {
      console.error(`[${name}] exited (${code ?? "signal"}); stopping the other services.`);
      shutdown(code ?? 1);
    }
  });
  return child;
});

let stopping = false;
function shutdown(exitCode = 0) {
  if (stopping) return;
  stopping = true;
  for (const child of children) {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGINT");
  }
  const timer = setTimeout(() => {
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    }
  }, 3000);
  timer.unref();
  Promise.all(children.map((child) => child.exitCode !== null || child.signalCode !== null
    ? Promise.resolve()
    : new Promise((resolve) => child.once("exit", resolve))))
    .finally(() => process.exit(exitCode));
}

process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));
