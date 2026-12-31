"""Prune only managed cache families, after replacement caches are visible."""
import argparse
import json
import os
import re
import subprocess

MAIN = "refs/heads/main"
TOOLKIT = re.compile(r"^toolkit-rust-v[23]-")
MRS = re.compile(r"^mrs-builder-linux-v[13]-")
VALIDATE = re.compile(r"^mrs-validate-linux-")
MIHOMO = re.compile(r"^mihomo-linux-amd64-stable-v1-")


def family(key):
    for name, prefix in (("toolkit", TOOLKIT), ("mrs", MRS), ("validate", VALIDATE), ("mihomo", MIHOMO)):
        if prefix.match(key):
            return name
    return None


def select(caches, scope, live_refs, toolkit_key="", mrs_key="", mihomo_key=""):
    """Plan deletions without mutating the input; never touch unknown caches."""
    remove = []
    if scope == "cargo":
        replacement = {"toolkit": toolkit_key, "mrs": mrs_key}
        for name, key in replacement.items():
            if key and family(key) != name:
                raise ValueError("Unexpected replacement cache key")
        available = {
            name: any(c["ref"] == MAIN and c["key"] == key for c in caches)
            for name, key in replacement.items() if key
        }
        for c in caches:
            name = family(c["key"])
            ref = c["ref"]
            if name not in ("toolkit", "mrs", "validate"):
                continue
            if ref.startswith("refs/heads/") and ref not in live_refs:
                remove.append(c)
            elif ref == MAIN:
                if name == "validate" and available.get("mrs"):
                    remove.append(c)
                elif available.get(name) and c["key"] != replacement[name]:
                    remove.append(c)
    elif scope == "mihomo":
        if not mihomo_key or family(mihomo_key) != "mihomo":
            raise ValueError("Unexpected Mihomo cache key")
        candidates = [c for c in caches if c["ref"] == MAIN and family(c["key"]) == "mihomo"]
        if any(c["key"] == mihomo_key for c in candidates):
            previous = sorted((c for c in candidates if c["key"] != mihomo_key),
                              key=lambda c: (c["created_at"], c["id"]), reverse=True)
            remove.extend(previous[1:])
    else:
        raise ValueError("Unknown cache scope")
    return remove


def api(path, *flags):
    return subprocess.check_output(["gh", "api", *flags, path], text=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("scope", choices=("cargo", "mihomo"))
    parser.add_argument("--toolkit-key", default="")
    parser.add_argument("--mrs-key", default="")
    parser.add_argument("--mihomo-key", default="")
    args = parser.parse_args()
    if os.environ.get("GITHUB_REF") != MAIN:
        raise SystemExit("Only main may prune managed caches")
    repo = os.environ["GITHUB_REPOSITORY"]
    pages = json.loads(api(f"repos/{repo}/actions/caches?per_page=100", "--paginate", "--slurp"))
    caches = [c for page in pages for c in page["actions_caches"]]
    refs = {MAIN}
    if args.scope == "cargo":
        pages = json.loads(api(f"repos/{repo}/branches?per_page=100", "--paginate", "--slurp"))
        refs = {"refs/heads/" + b["name"] for page in pages for b in page}
        if MAIN not in refs:
            raise SystemExit("Main not found; refusing to prune")
    remove = select(caches, args.scope, refs, args.toolkit_key, args.mrs_key, args.mihomo_key)
    removed_bytes = 0
    for c in remove:
        print(f"Removing {c['key']} ({c['ref']}, {c['size_in_bytes'] / 2**20:.1f} MiB)", flush=True)
        subprocess.run(["gh", "api", "--method", "DELETE", f"repos/{repo}/actions/caches/{c['id']}", "--silent"], check=True)
        removed_bytes += c["size_in_bytes"]
    print(f"Removed {len(remove)} managed caches ({removed_bytes / 2**20:.1f} MiB); "
          f"inventory before cleanup: {sum(c['size_in_bytes'] for c in caches) / 2**20:.1f} MiB")


if __name__ == "__main__":
    main()
