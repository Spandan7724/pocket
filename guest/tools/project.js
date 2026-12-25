// Installs what a project's files ask for and the VM lacks (V7, V16). Runs in the VM as its user:
// `node - FOLDER...`. Lines for the user start with "+ " (passing), "= " (to stay) or "! " (failed).
// Exit status: 0 nothing to do, else 20 with 1 added if something was installed, 2 if something
// cannot be, 4 if something could not be this time.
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
    const r = spawnSync("mise", ["ls", "--current", "--json", ...flags], { cwd: dir, env, encoding: "utf8", timeout: 60000 });
    const all = JSON.parse(r.stdout || "{}");
    // mise leaves out what it cannot look up now.
    for (const l of (r.stderr || "").split("\n")) {
      const [, tool, file, version, unknown] = l.match(/Failed to resolve tool version list for (\S+): \[([^\]]+)\] \S+?@(\S+): (.*)/) || [];
      if (tool) (all[tool] ||= []).push({ version, unknown, source: { path: file.replace(/^~(?=\/)/, HOME) } });
    }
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

/// The version ranges in the files of `dir` for tools without an exact version there.
function ranges(dir) {
  const set = known(dir);
  const found = {};
  if (!set.node) {
    try {
      const range = JSON.parse(text(dir, "package.json") || "{}").engines?.node;
      if (typeof range === "string" && semver.validRange(range)) found.node = range;
    } catch {}
  }
  if (!set.python) {
    const range = (text(dir, "pyproject.toml") || "").match(/^\s*requires-python\s*=\s*["']([^"'\n]{1,100})["']/m);
    if (range && semver.validRange(python(range[1]))) found.python = python(range[1]);
  }
  return found;
}

const SAYS = { node: "package.json", python: "pyproject.toml" };
const EXACT = { node: ".nvmrc", python: ".python-version" };

function using(dir, tool) {
  return tool === "node"
    ? out(dir, "node", "--version")
    : out(dir, "python3", "-c", "import platform; print(platform.python_version())");
}

/// The newest version of `tool` in all of `wanted`; null without one, undefined if unknown.
function newest(dir, tool, wanted) {
  const all = (out(dir, "mise", "ls-remote", tool) || "").split("\n").filter((v) => semver.valid(v));
  if (!all.length) return undefined;
  const fit = all.filter((v) => wanted.every((r) => semver.satisfies(v, r)));
  // Where the project leaves it open, not an odd-numbered Node, which nobody maintains for long.
  const calm = tool === "node" ? fit.filter((v) => semver.major(v) % 2 === 0) : fit;
  return semver.maxSatisfying(calm, "*") || semver.maxSatisfying(fit, "*");
}

/// Languages that are used, without a word on the version: [tool, version, why].
function gaps(dir) {
  const has = (f) => fs.existsSync(path.join(dir, f));
  const set = known(dir);
  const found = [];
  // Java 8 knows `-version` only.
  const ask = { go: "version", java: "-version" };
  const program = (p) => out(dir, "sh", "-c", `command -v ${p} && ${p} ${ask[p] || "--version"}`) !== null;
  const need = (tool, prog, files, version = "latest") => {
    const f = files.find(has);
    if (f && !set[tool] && !program(prog)) found.push([tool, version, f]);
  };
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

/// How long a failed install is not tried again; the host drops its template after as long.
const PATIENCE = 3600e3;
/// Failures that say nothing about the version asked for.
const PASSING =
  /time[d ]*out|resolve|dns|connect|network|unreachable|reset|certificate|error sending|rate limit|forbidden|denied|\b(401|403|407|408|425|429|5\d\d)\b/i;

function state() {
  try {
    return JSON.parse(fs.readFileSync(STATE, "utf8")) || {};
  } catch {
    return {};
  }
}

function remember(change) {
  const s = state();
  change(s);
  fs.mkdirSync(path.dirname(STATE), { recursive: true });
  fs.writeFileSync(STATE, JSON.stringify(s));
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
  let [did, refused, passing] = [false, false, false];
  const told = new Set();
  const install = async (dir, tool, wish, why, args, unknown) => {
    const version = unknown || (/^\d/.test(wish) && wish.includes(".")) ? wish : out(dir, "mise", "latest", `${tool}@${wish}`) || wish;
    const name = `${tool} ${version}`;
    const key = `failed:${tool}@${wish}`;
    if (told.has(key)) return false;
    const failed = (error) => {
      told.add(key);
      const net = /tunnel error|\b403\b/.test(error) ? " (is it allowed by this VM's network rules? `pocket logs` shows what was refused)" : "";
      say("!", `${name}, which ${why} asks for, could not be installed: ${error}${net}`);
    };
    if (unknown) {
      passing = true;
      failed(unknown);
      return false;
    }
    const before = state()[key];
    const age = Date.now() - before?.at;
    if (age >= 0 && age < PATIENCE) {
      refused = true;
      told.add(key);
      const ago = Math.round(age / 60e3);
      say("!", `${name}, which ${why} asks for, is missing: its install failed ${ago ? `${ago} min` : "a moment"} ago: ${before.error} (to try again: mise ${args.join(" ")})`);
      return false;
    }
    say("+", `installing ${name} (${why})`);
    const started = Date.now();
    const error = await mise(dir, args);
    if (!error) {
      did = true;
      say("=", `installed ${name} for ${why} (${Math.round((Date.now() - started) / 1000)}s)`);
      return true;
    }
    failed(error);
    if (PASSING.test(error)) {
      passing = true;
    } else {
      refused = true;
      remember((s) => (s[key] = { at: Date.now(), error }));
    }
    return false;
  };
  const dirs = [...new Set(process.argv.slice(2))].filter((d) => fs.existsSync(d));
  for (const dir of dirs) {
    for (const [tool, l] of Object.entries(known(dir, "--missing"))) {
      for (const v of l) {
        const why = path.basename(v.source?.path || "the project");
        await install(dir, tool, v.version, why, ["install", `${tool}@${v.version}`], v.unknown);
      }
    }
  }

  // What follows sets the version for the whole VM, and only once per wish: whoever picks
  // another one afterwards keeps it.
  const here = Object.fromEntries(dirs.map((d) => [d, ranges(d)]));
  for (const tool of Object.keys(SAYS)) {
    const old = state()[`ranges:${tool}`] || {};
    const all = { ...old };
    for (const d of dirs) {
      delete all[d];
      if (here[d][tool]) all[d] = here[d][tool];
    }
    const asking = dirs.filter((d) => here[d][tool]);
    const wish = JSON.stringify(Object.entries(all).sort());
    if (!asking.length || state()[`done:${tool}`] === wish) continue;
    remember((s) => (s[`ranges:${tool}`] = all));
    const at = asking.at(-1);
    const now = semver.coerce(using(at, tool) || "");
    if (now && Object.values(all).every((r) => semver.satisfies(now, r))) {
      remember((s) => (s[`done:${tool}`] = wish));
      continue;
    }
    let version = newest(at, tool, Object.values(all));
    const alone = version === null;
    if (alone) version = newest(at, tool, [all[at]]);
    if (!version) {
      passing ||= version === undefined;
      refused ||= version === null;
      const why = version === null ? "there is no such version" : "the list of its versions could not be fetched";
      say("!", `${tool} ${all[at]}, which ${SAYS[tool]} asks for, could not be installed: ${why}`);
      continue;
    }
    if (await install(at, tool, version, SAYS[tool], ["use", "--global", `${tool}@${version}`])) {
      remember((s) => (s[`done:${tool}`] = wish));
      if (alone) {
        const list = Object.entries(all).map(([d, r]) => `${r} in ${d}`).join(", ");
        say("!", `no ${tool} fits all of the project (${list}): this VM has ${version}. ${EXACT[tool]} in a folder gives it its own`);
      }
    }
  }
  for (const dir of dirs) {
    for (const [tool, version, why] of gaps(dir)) {
      if (state()[`done:${tool}`] === version) continue;
      if (await install(dir, tool, version, why, ["use", "--global", `${tool}@${version}`])) {
        remember((s) => (s[`done:${tool}`] = version));
      }
    }
  }
  const flags = (did ? 1 : 0) + (refused ? 2 : 0) + (passing ? 4 : 0);
  return flags && 20 + flags;
}

main().then((code) => process.exit(code));
