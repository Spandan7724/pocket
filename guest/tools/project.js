// Installs what a project's files ask for and the VM lacks (V7, V16). Runs in the VM as its user:
// `node - FOLDER...`. Lines for the user start with "+ " (passing), "= " (to stay) or "! " (failed).
// Exit status: 0 nothing to do, 10 everything installed, 11 something failed.
"use strict";
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn, spawnSync } = require("child_process");
const semver = require("/usr/local/lib/node_modules/npm/node_modules/semver");

const HOME = os.homedir();
const SHIMS = path.join(HOME, ".local/share/mise/shims");
const STATE = path.join(HOME, ".local/state/pocket/project-tools.json");
const env = { ...process.env, PATH: `${SHIMS}:${process.env.PATH}`, MISE_YES: "1", NO_COLOR: "1" };

const say = (mark, text) => fs.writeSync(1, `${mark} ${text}\n`);

function out(cwd, cmd, ...args) {
  const r = spawnSync(cmd, args, { cwd, env, encoding: "utf8", timeout: 60000, stdio: ["ignore", "pipe", "ignore"] });
  return r.status === 0 ? r.stdout.trim() : null;
}

function text(dir, name) {
  try {
    const f = path.join(dir, name);
    return fs.statSync(f).size < 1 << 20 ? fs.readFileSync(f, "utf8") : "";
  } catch {
    return null;
  }
}

/// What mise finds in the project's own files, by tool. Not what holds for the whole VM.
function known(dir, ...flags) {
  try {
    const all = JSON.parse(out(dir, "mise", "ls", "--current", "--json", ...flags) || "{}");
    const own = (v) => !v.source?.path?.startsWith(path.join(HOME, ".config/mise/"));
    return Object.fromEntries(Object.entries(all).map(([t, l]) => [t, l.filter(own)]).filter(([, l]) => l.length));
  } catch {
    return {};
  }
}

/// A Python version range in the words of semver.
function python(spec) {
  return spec
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith("!="))
    .map((s) => {
      const compatible = s.match(/^~=\s*(\d+)\.(\d+)(\.\d+)?/);
      if (compatible) {
        const [, major, minor, patch] = compatible;
        return patch ? `~${major}.${minor}${patch}` : `^${major}.${minor}`;
      }
      return s.replace(/^===?\s*/, "").replace(/\.\*$/, ".x");
    })
    .join(" ");
}

/// The newest version of `tool` in `range`, unless the one in use is.
function ranged(dir, tool, using, range) {
  const now = semver.coerce(using || "");
  if (!semver.validRange(range) || (now && semver.satisfies(now, range))) return null;
  const all = (out(dir, "mise", "ls-remote", tool) || "").split("\n").filter((v) => semver.valid(v));
  // Where the project leaves it open, not an odd-numbered Node, which nobody maintains for long.
  const calm = tool === "node" ? all.filter((v) => semver.major(v) % 2 === 0) : all;
  return semver.maxSatisfying(calm, range) || semver.maxSatisfying(all, range) || range;
}

/// Tools that no version file names: [tool, version, why].
function gaps(dir) {
  const has = (f) => fs.existsSync(path.join(dir, f));
  const set = known(dir);
  const found = [];
  const program = (p) => out(dir, "sh", "-c", `command -v ${p} && ${p} ${p === "go" ? "version" : "--version"}`) !== null;
  const need = (tool, prog, files, version = "latest") => {
    const f = files.find(has);
    if (f && !set[tool] && !program(prog)) found.push([tool, version, f]);
  };
  if (!set.node) {
    let range = null;
    try {
      range = JSON.parse(text(dir, "package.json") || "{}").engines?.node;
    } catch {}
    const v = typeof range === "string" && ranged(dir, "node", out(dir, "node", "--version"), range);
    if (v) found.push(["node", v, "package.json"]);
  }
  if (!set.python) {
    const range = (text(dir, "pyproject.toml") || "").match(/^\s*requires-python\s*=\s*["']([^"'\n]{1,100})["']/m);
    const v = range && ranged(dir, "python", out(dir, "python3", "-c", "import platform; print(platform.python_version())"), python(range[1]));
    if (v) found.push(["python", v, "pyproject.toml"]);
  }
  need("go", "go", ["go.mod", "go.work"]);
  need("rust", "cargo", ["Cargo.toml", "rust-toolchain.toml", "rust-toolchain"]);
  need("ruby", "ruby", ["Gemfile"]);
  need("deno", "deno", ["deno.json", "deno.jsonc", "deno.lock"]);
  need("bun", "bun", ["bun.lock", "bun.lockb"]);
  need("pnpm", "pnpm", ["pnpm-lock.yaml"]);
  need("yarn", "yarn", ["yarn.lock"], "1");
  need("java", "java", ["pom.xml", "build.gradle", "build.gradle.kts"], "lts");
  return found;
}

function state() {
  try {
    return JSON.parse(fs.readFileSync(STATE, "utf8")) || {};
  } catch {
    return {};
  }
}

/// Runs mise and passes its progress on; its last words if it fails.
function mise(dir, args) {
  return new Promise((done) => {
    const p = spawn("mise", args, { cwd: dir, env, stdio: ["ignore", "pipe", "pipe"] });
    let tail = [];
    const read = (stream) => {
      let rest = "";
      stream.setEncoding("utf8");
      stream.on("data", (d) => {
        const lines = (rest + d).split(/[\r\n]+/);
        rest = lines.pop().slice(-1000);
        for (const l of lines.map((l) => l.replace(/^mise\s+/, "").trim()).filter(Boolean)) {
          tail = [...tail, l].slice(-20);
          say("+", l.slice(0, 200));
        }
      });
    };
    read(p.stdout);
    read(p.stderr);
    p.on("error", (e) => done(String(e)));
    p.on("close", (code) => {
      if (code === 0) return done(null);
      const errors = tail.filter((l) => /^ERROR /.test(l) && !/--verbose|Version:/.test(l));
      const why = errors[0] || tail.at(-1) || `mise ended with status ${code}`;
      done(why.replace(/^ERROR /, "").replace(/^Failed to install \S+: /, "").slice(0, 400));
    });
  });
}

async function main() {
  if (!out("/", "mise", "--version")) return 0;
  let [did, failed] = [false, false];
  const install = async (dir, tool, wish, why, args) => {
    const version = /^\d/.test(wish) && wish.includes(".") ? wish : out(dir, "mise", "latest", `${tool}@${wish}`) || wish;
    const name = `${tool} ${version}`;
    say("+", `installing ${name} (${why})`);
    const started = Date.now();
    const error = await mise(dir, args);
    if (error) {
      failed = true;
      say("!", `${name}, which ${why} asks for, could not be installed: ${error}`);
    } else {
      did = true;
      say("=", `installed ${name} for ${why} (${Math.round((Date.now() - started) / 1000)}s)`);
    }
    return !error;
  };
  for (const dir of new Set(process.argv.slice(2))) {
    if (!fs.existsSync(dir)) continue;
    for (const [tool, l] of Object.entries(known(dir, "--missing"))) {
      for (const v of l) {
        const why = path.basename(v.source?.path || "the project");
        await install(dir, tool, v.version, why, ["install", `${tool}@${v.version}`]);
      }
    }
    // Once per wish: whoever picks another version afterwards keeps it.
    const seen = state();
    for (const [tool, version, why] of gaps(dir)) {
      const key = `${dir}:${tool}`;
      if (seen[key] === `${version} ${why}`) continue;
      if (await install(dir, tool, version, why, ["use", "--global", `${tool}@${version}`])) {
        seen[key] = `${version} ${why}`;
        fs.mkdirSync(path.dirname(STATE), { recursive: true });
        fs.writeFileSync(STATE, JSON.stringify(seen));
      }
    }
  }
  return failed ? 11 : did ? 10 : 0;
}

main().then((code) => process.exit(code));
