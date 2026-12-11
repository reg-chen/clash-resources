"use strict";
// Local staged-source checks; never rewrite source files.
const { spawnSync } = require("node:child_process");
const path = require("node:path");

function git(args) {
    const result = spawnSync("git", args, { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
    if (result.error || result.status !== 0) throw new Error(result.error?.message || result.stderr || "git failed");
    return result.stdout;
}
function run(command, args, options = {}) {
    const result = spawnSync(command, args, { stdio: "inherit", ...options });
    if (result.error || result.status !== 0) throw new Error(result.error?.message || command + " failed");
}
const sourceFile = /^(tools|tests|overrides)\/.*\.(js|mjs|cjs|json)$/i;
const providerFile = /^(overrides\/vpn-providers\.js|tests\/vpn-providers\.test\.cjs)$/;
const mrsFile = /^tools\/(mrs-rust\/(src\/.*|Cargo\.(toml|lock))|toolkit-rust\/src\/(mrs\/.*|logging\.rs))$/;
const profileFile = /^configs\/(desktop|android-firewall-only|ios-firewall-only|windows-firewall-only)\.yaml$/;
function checkSyntax(file, content) {
    const suffix = path.extname(file).toLowerCase();
    if (suffix === ".json") JSON.parse(content.replace(/^\uFEFF/, ""));
    else if ([".js", ".mjs", ".cjs"].includes(suffix)) {
        // Repository .js files are scripts, and .mjs files are ES modules.
        run(process.execPath, ["--check", "--input-type=" + (suffix === ".mjs" ? "module" : "commonjs")], {
            input: content, stdio: ["pipe", "inherit", "inherit"]
        });
    }
}
function requireCleanInputs(paths) {
    // Runtime regression checks must not silently test unstaged input instead.
    if (git(["diff", "--name-only", "-z", "--", ...paths]).length) {
        throw new Error("Stage or stash unstaged changes in regression-test inputs first.");
    }
}
function main() {
    try {
        run("git", ["diff", "--cached", "--check"]);
        const changed = git(["diff", "--cached", "--no-renames", "--name-only", "-z"]).split("\0").filter(Boolean);
        const present = git(["diff", "--cached", "--no-renames", "--name-only", "--diff-filter=ACMT", "-z"]).split("\0").filter(Boolean);
        for (const file of present.filter(file => sourceFile.test(file))) {
            try { checkSyntax(file, git(["show", ":" + file])); }
            catch (error) { throw new Error(file + ": " + error.message); }
        }
        if (changed.some(file => providerFile.test(file))) {
            requireCleanInputs(["overrides/vpn-providers.js", "tests/vpn-providers.test.cjs"]);
            run(process.execPath, ["tests/vpn-providers.test.cjs"]);
        }
        if (changed.some(file => mrsFile.test(file))) {
            requireCleanInputs(["tools/mrs-rust", "tools/toolkit-rust/src/mrs", "tools/toolkit-rust/src/logging.rs"]);
            run("cargo", ["test", "--manifest-path", "tools/mrs-rust/Cargo.toml", "--locked"]);
        }
        if (changed.some(file => profileFile.test(file))) {
            requireCleanInputs(["configs", "rules", "tools/mrs-rust", "tools/toolkit-rust/src/mrs",
                "tools/toolkit-rust/src/logging.rs", "tools/third-party-mrs-sources.json",
                "tools/third-party-mrs-provenance.json", "tools/third-party-mrs-sha256.json"]);
            run("cargo", ["run", "--manifest-path", "tools/mrs-rust/Cargo.toml", "--locked", "--", "verify", "."]);
        }
        return 0;
    } catch (error) {
        console.error("[preflight] " + error.message);
        return 1;
    }
}
if (require.main === module) process.exitCode = main();
module.exports = { main, checkSyntax };
