"""Small offline regression suite for cache lifecycle and deletion boundaries."""
from pathlib import Path
import importlib.util
import tempfile
import unittest
from unittest.mock import patch


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cargo = load("cargo_cache", "cargo-dependency-cache.py")
prune = load("prune", "prune-action-caches.py")


def record(i, key, ref=prune.MAIN):
    return {"id": i, "key": key, "ref": ref, "created_at": f"2026-12-{i:02}T00:00:00Z", "size_in_bytes": i}


class CacheTests(unittest.TestCase):
    def test_initialize_preexisting_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = root / "tools/mrs-rust/target"
            target.mkdir(parents=True)
            self.assertEqual(cargo.prepare(root, "mrs"), target)
            self.assertTrue((target / "CACHEDIR.TAG").read_bytes().startswith(cargo.SIGNATURE))
            cargo.prepare(root, "mrs")
            (target / "CACHEDIR.TAG").write_text("invalid")
            with self.assertRaises(ValueError):
                cargo.prepare(root, "mrs")
            self.assertEqual((target / "CACHEDIR.TAG").read_text(), "invalid")

    def test_clean_only_own_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for crate in cargo.PROJECTS:
                target = cargo.prepare(root, crate)
                name = cargo.PROJECTS[crate][2][0]
                dependency = "serde-12345678"
                for profile in ("debug", "release"):
                    for sub in cargo.SUBDIRS:
                        d = target / profile / sub
                        d.mkdir(parents=True)
                        (d / (name + "-abcdef")).mkdir()
                        (d / dependency).mkdir()
                    (target / profile / "project-export.zip").write_bytes(b"keep")
                with patch.object(cargo.subprocess, "run") as run:
                    cargo.clean(root, crate)
                    self.assertEqual(run.call_args.args[0][-2:], ["-p", cargo.PROJECTS[crate][1]])
                    self.assertTrue(run.call_args.kwargs["check"])
                for profile in ("debug", "release"):
                    for sub in cargo.SUBDIRS:
                        self.assertFalse((target / profile / sub / (name + "-abcdef")).exists())
                        self.assertTrue((target / profile / sub / dependency).exists())
                    self.assertTrue((target / profile / "project-export.zip").exists())

    def test_prune_cargo_replacement_and_live_branches(self):
        rows = [record(1, "toolkit-rust-v2-old"), record(2, "toolkit-rust-v3-new"),
                record(3, "mrs-builder-linux-v1-old"), record(4, "mrs-builder-linux-v3-new"),
                record(5, "mrs-validate-linux-old", "refs/heads/deleted"),
                record(6, "mrs-validate-linux-live", "refs/heads/live"),
                record(7, "unknown-cache", "refs/heads/deleted"),
                record(8, "mihomo-linux-amd64-stable-v1-v1.19.36"),
                record(9, "mrs-validate-linux-old")]
        refs = {prune.MAIN, "refs/heads/live"}
        self.assertEqual([c["id"] for c in prune.select(rows, "cargo", refs, "toolkit-rust-v3-new", "mrs-builder-linux-v3-new")], [1,3,5,9])
        self.assertEqual([c["id"] for c in prune.select(rows, "cargo", refs, "toolkit-rust-v3-missing", "mrs-builder-linux-v3-missing")], [5])
        self.assertEqual([c["id"] for c in prune.select(rows, "cargo", refs, "toolkit-rust-v3-new")], [1,5])

    def test_keep_current_and_previous_mihomo(self):
        prefix = "mihomo-linux-amd64-stable-v1-"
        rows = [record(1, prefix+"v1"), record(2, prefix+"v2"), record(3, prefix+"v3"), record(4,"unknown")]
        self.assertEqual([c["id"] for c in prune.select(rows, "mihomo", {prune.MAIN}, mihomo_key=prefix+"v3")], [1])
        self.assertEqual(prune.select(rows, "mihomo", {prune.MAIN}, mihomo_key=prefix+"v4"), [])


if __name__ == "__main__":
    unittest.main()
