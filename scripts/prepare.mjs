// Builds the package when npm asks for it, also where npm has only just fetched it from a Git address.
// For `npm install -g github:…` npm prepares that copy with the settings of a global install. That puts no compiler
// into it, and puts a link to it where the package itself should go, although npm deletes the copy right after.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const tsc = path.join("node_modules", "typescript", "bin", "tsc");

function run(args, env = process.env) {
  const { status, error } = spawnSync(process.execPath, args, { stdio: "inherit", env });
  if (error) throw error;
  if (status !== 0) process.exit(status ?? 1);
}

if (!fs.existsSync(tsc)) {
  const npm = process.env.npm_execpath;
  if (!npm) throw new Error("TypeScript is not installed here. Run npm ci first.");
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^npm_config_(?:global|location|prefix|local_prefix|omit|include|production)$/i.test(name)));
  run([npm, "ci", "--include=dev", "--ignore-scripts", "--no-audit", "--no-fund"], env);
}
run([tsc, "-p", "tsconfig.json"]);

const here = fs.realpathSync(".");
const prefix = process.env.npm_config_global_prefix ?? process.env.npm_config_prefix;
if (process.env.npm_config_global === "true" && prefix && here.split(path.sep).join("/").includes("/_cacache/tmp/")) {
  const { name } = JSON.parse(fs.readFileSync("package.json", "utf8"));
  for (const folder of [path.join(prefix, "lib", "node_modules"), path.join(prefix, "node_modules")]) {
    const link = path.join(folder, name);
    // Nothing but the link to this very copy is touched.
    if (fs.lstatSync(link, { throwIfNoEntry: false })?.isSymbolicLink() && fs.existsSync(link) && fs.realpathSync(link) === here) {
      fs.unlinkSync(link);
      fs.mkdirSync(link);
    }
  }
}
