"use strict";
// Local pre-push throttle. API writes and --no-verify bypass this hook.
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { randomUUID } = require("node:crypto");
const WINDOW_SECONDS = 600;
const MAX_ATTEMPTS = 3;
const OVERRIDE_VAR = "CLASH_PUSH_GUARD_OVERRIDE";

function recentAttempts(saved, now) {
    if (!Array.isArray(saved)) throw new Error("Invalid push guard state");
    return saved.filter(timestamp => {
        if (typeof timestamp !== "number" || !Number.isFinite(timestamp)) throw new Error("Invalid push guard timestamp");
        return 0 <= now - timestamp && now - timestamp < WINDOW_SECONDS;
    }).sort((a, b) => a - b);
}
function main() {
    let stateFile, now, recent;
    try {
        stateFile = path.resolve(execFileSync("git", ["rev-parse", "--git-path", "push-guard-attempts.json"], {
            encoding: "utf8", stdio: ["ignore", "pipe", "ignore"]
        }).trim());
        const saved = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, "utf8")) : [];
        now = Date.now() / 1000;
        recent = recentAttempts(saved, now);
    } catch (error) {
        console.error("[push-guard] Cannot verify push frequency: " + error.message);
        return 1;
    }
    if (recent.length >= MAX_ATTEMPTS && process.env[OVERRIDE_VAR] !== "1") {
        const remaining = Math.ceil(WINDOW_SECONDS - (now - recent[0]));
        console.error("[push-guard] Blocked: " + recent.length + " push attempts in 10 minutes.\n" +
            "Combine changes and retry after approximately " + remaining + " seconds.\n" +
            "To intentionally override: set " + OVERRIDE_VAR + "=1 for this push.\n" +
            "This guard does not cover GitHub API writes.");
        return 1;
    }
    // Record attempts, not successes; preserve Unix seconds in the Git directory.
    recent.push(now);
    const tmp = stateFile + "." + randomUUID() + ".tmp";
    let created = false;
    try {
        fs.writeFileSync(tmp, JSON.stringify(recent), { encoding: "utf8", flag: "wx" });
        created = true;
        fs.renameSync(tmp, stateFile);
    } catch (error) {
        console.error("[push-guard] Cannot record push attempt: " + error.message);
        return 1;
    } finally {
        if (created) try { fs.rmSync(tmp, { force: true }); } catch (_) { /* best effort */ }
    }
    if (recent.length === MAX_ATTEMPTS) console.log("[push-guard] Third push attempt in 10 minutes; next one will be blocked.");
    return 0;
}
if (require.main === module) process.exitCode = main();
module.exports = { main, recentAttempts };
