"""Prepare a known Cargo cache directory and remove workspace-owned outputs."""
from pathlib import Path
import argparse
import re
import shutil
import subprocess

PROJECTS = {
    "toolkit": ("tools/toolkit-rust", "vpn-network-toolkit-core",
                ("vpn-network-toolkit-core", "vpn-network-toolkit", "vpn_network_toolkit_core", "vpn_network_toolkit")),
    "mrs": ("tools/mrs-rust", "mrs-builder", ("mrs-builder", "mrs_builder")),
}
SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
SUBDIRS = (".fingerprint", "build", "deps")


def target_dir(root, crate):
    path = root / PROJECTS[crate][0] / "target"
    # Never mark or clean a redirected directory.
    for p in (path.parent.parent, path.parent, path):
        if p.is_symlink() or p.resolve() != p:
            raise ValueError(f"Unexpected cache directory: {p}")
    return path


def prepare(root, crate):
    path = target_dir(root, crate)
    path.mkdir(parents=True, exist_ok=True)
    tag = path / "CACHEDIR.TAG"
    if tag.is_symlink():
        raise ValueError("CACHEDIR.TAG is a symlink")
    if not tag.exists():
        tag.write_bytes(SIGNATURE + b"\n# Cargo build cache directory.\n")
    if not tag.is_file() or not tag.read_bytes().startswith(SIGNATURE):
        raise ValueError("Invalid CACHEDIR.TAG; refusing to clean")
    return path


def remove_residual_outputs(path, crate):
    """Only remove known local crate names in directories included by the cache."""
    names = PROJECTS[crate][2]
    pattern = re.compile(r"^(?:lib)?(?:" + "|".join(map(re.escape, names)) + r")(?:[-.]|$)", re.I)
    for profile in ("debug", "release"):
        for subdir in SUBDIRS:
            directory = path / profile / subdir
            if directory.resolve() != directory:
                raise ValueError(f"Unexpected redirected cache path: {directory}")
            if not directory.is_dir():
                continue
            for entry in directory.iterdir():
                if not pattern.match(entry.name):
                    continue
                if entry.is_symlink() or entry.is_file():
                    entry.unlink()
                elif entry.is_dir():
                    shutil.rmtree(entry)
                else:
                    raise ValueError(f"Unexpected workspace artifact: {entry}")
                print(f"Removed residual workspace artifact: {entry.name}")


def clean(root, crate):
    path = prepare(root, crate)
    project, package, _ = PROJECTS[crate]
    subprocess.run(
        ["cargo", "clean", "--locked", "--manifest-path", str(root / project / "Cargo.toml"),
         "--target-dir", str(path), "-p", package],
        cwd=root, check=True,
    )
    remove_residual_outputs(path, crate)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("crate", choices=PROJECTS)
    parser.add_argument("mode", choices=("prepare", "clean"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    (prepare if args.mode == "prepare" else clean)(root, args.crate)
