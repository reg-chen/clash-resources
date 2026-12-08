"""Private Windows MRS build, using the same parser/compiler as public CI."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path

from mrs_build import build, fetch_source_bytes, validate_source, artifact_matches, file_digest, builder_source_identity
from mrs_provenance import verify_source_snapshots
from mrs_ip import SPAMHAUS_URL, parse_spamhaus_drop
import controller
import mrs_compiler
import toolkit_log

TASK_NAME = "Clash Local MRS Refresh"
MIN_HOURS = 1
MAX_HOURS = 31 * 24
DEFAULT_ROOT = r"P:\Clash"
PROVIDERS = {
    "combined-security": "rules/security/mrs/combined.mrs",
    "combined-security-ip": "rules/security/mrs/combined-ip.mrs",
    "combined-privacy": "rules/privacy/mrs/combined.mrs",
    "combined-ads": "rules/ads/mrs/combined.mrs",
}
CUSTOM = ("security", "privacy", "ads")
BUILD_STATE = "tools/local-mrs-build-state.json"


def bundled(name):
    return Path(getattr(sys, "_MEIPASS", Path(__file__).parent)) / name


def catalog():
    return json.loads(bundled("third-party-mrs-sources.json").read_text(encoding="utf-8"))


def profile_path():
    base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    return base / "reg-chen" / "VPN-Network-Toolkit" / "local-mrs.json"


def load_profile():
    path = profile_path()
    if not path.exists():
        return {"sources": [s["name"] for s in catalog() if s.get("distribution", "public") == "public"],
                "directory": DEFAULT_ROOT, "mihomo": "",
                "hours": 2, "notify_controller": True, "notify_warp_controller": False,
                "controller_url": controller.DEFAULT_URL}
    profile = json.loads(path.read_text(encoding="utf-8"))
    profile.setdefault("notify_controller", profile.get("notify_mihomo", True))
    profile.setdefault("notify_warp_controller", False)
    profile.setdefault("controller_url", controller.DEFAULT_URL)
    return profile


def needs_takeover(root):
    root = Path(root).expanduser().resolve()
    return (not (root / ".local-mrs").is_file()
            and any((root / relative).exists() for relative in PROVIDERS.values()))


def validate_hours(hours):
    if type(hours) is not int or not MIN_HOURS <= hours <= MAX_HOURS:
        raise ValueError(f"排程間隔必須為 {MIN_HOURS}–{MAX_HOURS} 的整數小時。")
    return hours


def validate(profile):
    ids = profile.get("sources")
    if not isinstance(ids, list) or any(not isinstance(v, str) for v in ids):
        raise ValueError("Invalid source selection")
    selected = [s for s in catalog() if s["name"] in ids]
    if len(selected) != len(set(ids)):
        raise ValueError("Unknown source selection; update toolkit")
    for category in CUSTOM:
        if not any(s["name"].startswith(category + "-") and s.get("behavior") != "ipcidr" for s in selected):
            raise ValueError(f"至少選擇一個 {category} 網域來源。")
    if not any(s.get("behavior") in ("ipcidr", "domain-ipcidr") for s in selected):
        raise ValueError("至少選擇一個 IPv4 來源。")
    validate_hours(profile.get("hours"))
    if not str(profile.get("directory", "")).strip():
        raise ValueError("請選擇本機輸出目錄。")
    root = Path(profile["directory"]).expanduser()
    if not root.is_absolute() or root == Path(root.anchor):
        raise ValueError("請使用獨立的絕對輸出目錄。")
    manual = str(profile.get("mihomo") or "").strip()
    exe = Path(manual).expanduser() if manual else None
    if exe is not None and not exe.is_absolute():
        raise ValueError("Mihomo 備援路徑必須為絕對路徑。")
    root = root.resolve()
    if any((parent / ".git").exists() for parent in (root, *root.parents)):
        raise ValueError("本機輸出不可位於 Git 工作樹內。")
    if needs_takeover(root) and profile.get("takeover_root") != str(root):
        raise ValueError("輸出目錄已有 MRS；須先切換為 file provider 並確認接管。")
    if controller.notify_enabled(profile) or profile.get("notify_warp_controller", False):
        controller.normalize_url(profile.get("controller_url", controller.DEFAULT_URL))
    return selected, root, exe.resolve() if exe is not None else None


def save_profile(profile):
    validate(profile)
    _write_profile(profile)


def save_controller_settings(*, notify_mrs, notify_warp, url, secret):
    """Persist shared notification settings without requiring a valid MRS build."""
    profile = load_profile()
    url = controller.normalize_url(url)
    profile.update(notify_controller=bool(notify_mrs),
                   notify_warp_controller=bool(notify_warp),
                   controller_url=url,
                   controller_secret_dpapi=controller.protect_secret(secret))
    _write_profile(profile)


def _write_profile(profile):
    path = profile_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as file:
        tmp = Path(file.name)
        json.dump(profile, file, ensure_ascii=False, indent=2)
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def workspace_path():
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    return base / "reg-chen" / "VPN-Network-Toolkit" / "local-mrs"


def log_path():
    return toolkit_log.log_path(toolkit_log.MRS)


@contextlib.contextmanager
def build_lock(path):
    # Keep the lock inode stable: deleting it could let another process acquire
    # a different lock. It is stored in LocalAppData, never in the output root.
    with path.open("a+b") as handle:
        handle.seek(0)
        if sys.platform == "win32":
            import msvcrt
            if not handle.read(1):
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


PUBLISH_TEMP = re.compile(r"\.local-mrs-publish-[0-9a-f]{32}\.tmp")
LEGACY_TEMP = re.compile(r"\.(?:build|rollback)-[a-z0-9_]{8}")


def cleanup_workspace(work):
    # A crash may leave a same-volume publication temporary file outside
    # AppData. Only remove the exact paths recorded before creating them.
    journal = work / "publish-journal"
    if journal.is_dir():
        for record in journal.glob("*.json"):
            try:
                path = Path(json.loads(record.read_text(encoding="utf-8")))
            except (ValueError, TypeError):
                # An interrupted journal write precedes creation of its temp.
                continue
            if not path.is_absolute() or not PUBLISH_TEMP.fullmatch(path.name):
                raise RuntimeError("Invalid local MRS cleanup record")
            path.unlink(missing_ok=True)
    if work.exists():
        shutil.rmtree(work)


def cleanup_legacy(root):
    # Migrate only the old toolkit's named artifacts, not arbitrary dotfiles.
    old_lock = root / ".build.lock"
    if not old_lock.is_file():
        return
    with build_lock(old_lock):
        for path in root.iterdir():
            if LEGACY_TEMP.fullmatch(path.name) and path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
    old_lock.unlink(missing_ok=True)


@contextlib.contextmanager
def build_workspace(root, *, already_locked=False):
    base = workspace_path()
    base.mkdir(parents=True, exist_ok=True)
    work = base / "work"
    # A single profile is shared by scheduled and interactive executions.
    lock = contextlib.nullcontext() if already_locked else build_lock(base / "build.lock")
    with lock:
        cleanup_workspace(work)
        cleanup_legacy(root)
        try:
            yield work
        finally:
            cleanup_workspace(work)


def replace_published(source, target, work):
    try:
        os.replace(source, target)
        return
    except OSError as exc:
        if exc.errno != errno.EXDEV and getattr(exc, "winerror", None) != 17:
            raise
    # Atomic rename requires the target volume (e.g. C: AppData -> P: MRS).
    # Record the exact temporary path before creating it, so even termination
    # during copying cannot leave an untracked file in the output directory.
    journal = work / "publish-journal"
    journal.mkdir(parents=True, exist_ok=True)
    key = uuid.uuid4().hex
    pending = target.parent / (".local-mrs-publish-" + key + ".tmp")
    record = journal / (key + ".json")
    with record.open("x", encoding="utf-8") as stream:
        json.dump(str(pending.absolute()), stream)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        with pending.open("xb") as stream, source.open("rb") as original:
            shutil.copyfileobj(original, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, target)
    finally:
        pending.unlink(missing_ok=True)
        record.unlink(missing_ok=True)


def override_yaml(root):
    lines = ["# Merge into the PC profile only; keep all existing RULE-SET entries.",
             "rule-providers:"]
    for name, relative in PROVIDERS.items():
        lines.extend([f"  {name}:", "    type: file",
                      f"    behavior: {'ipcidr' if name.endswith('-ip') else 'domain'}",
                      "    format: mrs",
                      "    path: " + json.dumps(str(root / relative), ensure_ascii=False)])
    return "\n".join(lines) + "\n"


def publish(stage, root, paths, work):
    """Validate all candidates first; replace individually and roll back on errors."""
    with tempfile.TemporaryDirectory(prefix="rollback-", dir=work) as folder:
        backups = Path(folder)
        completed = []
        for relative in paths:
            source = stage / relative
            target = root / relative
            if not source.is_file():
                raise RuntimeError(f"Missing candidate: {relative}")
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                backup = backups / relative
                backup.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, backup)
        try:
            for relative in paths:
                replace_published(stage / relative, root / relative, work)
                completed.append(relative)
        except BaseException:
            for relative in reversed(completed):
                backup = backups / relative
                target = root / relative
                if backup.is_file():
                    replace_published(backup, target, work)
                else:
                    target.unlink(missing_ok=True)
            raise


def digest(data):
    return hashlib.sha256(data).hexdigest()


def builder_identity():
    # Frozen EXE identity invalidates cache when the toolkit changes, including
    # parser semantics. Source runs use the same relevant Python files.
    if getattr(sys, "frozen", False):
        return file_digest(Path(sys.executable))
    return {**builder_source_identity(), "local_mrs.py": file_digest(Path(__file__))}


def fetch_spamhaus_daily(item):
    # Local MRS run already holds the cross-process build lock. A validated
    # cache is shared by GUI and scheduled invocations, not by output roots.
    cache = workspace_path() / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / "spamhaus-drop-v4.jsonl"
    attempt = cache / "spamhaus-drop-v4.attempt"
    now = time.time()
    stale = None
    if target.is_file():
        try:
            raw = target.read_bytes()
            parse_spamhaus_drop(raw)
            age = max(0, now - target.stat().st_mtime)
            if age < 86400:
                return raw
            stale = raw
        except (OSError, ValueError):
            toolkit_log.emit("WARNING: Spamhaus cached feed is invalid; not using it.")
    def fallback(reason):
        if stale is None:
            raise RuntimeError(f"Spamhaus DROP unavailable: {reason}; no valid cached feed")
        toolkit_log.emit(f"WARNING: Spamhaus DROP stale cache ({age / 3600:.1f}h): {reason}")
        return stale
    # A failed download must not trigger extra requests within the daily limit.
    if attempt.is_file() and now - attempt.stat().st_mtime < 86400:
        return fallback("download already attempted within 24 hours")
    attempt.touch()
    try:
        raw = fetch_source_bytes(item["source"], item["name"], attempts=1)
        parse_spamhaus_drop(raw)
    except (OSError, ValueError, RuntimeError) as exc:
        return fallback(type(exc).__name__)
    tmp = target.with_suffix(".tmp")
    try:
        tmp.write_bytes(raw)
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)
    return raw


def fetch_inputs(entries):
    data = {}
    for item in entries:
        validate_source(item)
        url = item["source"]
        data[item["name"]] = (fetch_spamhaus_daily(item) if url == SPAMHAUS_URL
                              else fetch_source_bytes(url, item["name"]))
    return data


def current_build(root, fingerprint, entries, source_bytes):
    # Cache is valid only when every selected raw snapshot and all four
    # compiled outputs still match the last successful build.
    try:
        if json.loads((root / BUILD_STATE).read_text(encoding="utf-8")) != fingerprint:
            return False
        manifest = json.loads((root / "tools/third-party-mrs-provenance.json").read_text(encoding="utf-8"))
        inputs = manifest["inputs"]
        if len(inputs) != len(entries) or {i["name"]: i["source_sha256"] for i in inputs} != fingerprint["sources"]:
            return False
        if any(i["source_size_bytes"] != len(source_bytes[i["name"]]) for i in inputs):
            return False
        verify_source_snapshots(root, inputs)
        outputs = manifest["outputs"]
        if len(outputs) != len(PROVIDERS) or {o["path"] for o in outputs} != set(PROVIDERS.values()):
            return False
        for item in outputs:
            path = root / item["path"]
            if not artifact_matches(path, item):
                return False
        return ((root / "local-mrs.yaml").read_text(encoding="utf-8") == override_yaml(root)
                and all((root / path).is_file() for path in (
                    ".local-mrs", "mrs-overlap.md", "mrs-skipped.md", "tools/third-party-mrs-sha256.json")))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def _run(profile, selected, root, work, *, on_notify=None, on_diagnostic=None, on_status=None):
    def status(message):
        if on_status is not None:
            on_status(message)
        else:
            toolkit_log.emit(message)

    def notify(root, outputs):
        try:
            pending = controller.refresh(root, profile, PROVIDERS, outputs, on_diagnostic=on_diagnostic)
        except Exception as exc:
            message = f"Controller refresh pending: {controller.describe_error(exc)}"
            if on_diagnostic is not None:
                on_diagnostic(message)
            else:
                toolkit_log.emit(message)
            pending = list(PROVIDERS) if controller.notify_enabled(profile) else []
        if on_notify is not None:
            on_notify(pending)
    exe = mrs_compiler.resolve(profile)
    # Desktop uses four combined outputs, not the iOS standalone artifact.
    entries = [{k: v for k, v in item.items() if k != "target"} for item in selected]
    raw = fetch_inputs(entries)
    custom = {}
    for category in CUSTOM:
        relative = Path("rules") / category / "custom.txt"
        source = root / relative
        if not source.is_file():
            bundled_source = bundled("mrs-custom-" + category + ".txt")
            if not getattr(sys, "frozen", False) and not bundled_source.is_file():
                bundled_source = Path(__file__).resolve().parent.parent / relative
            source.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(bundled_source, source)
        custom[relative.as_posix()] = source.read_bytes()
    fingerprint = {
        "schema": 1, "entries": entries, "sources": {name: digest(data) for name, data in raw.items()},
        "custom": {name: digest(data) for name, data in custom.items()},
        "compiler": file_digest(exe), "builder": builder_identity(),
    }
    # A future binary/secondary analysis source must also be fingerprinted
    # before it is safe to skip its build.
    cacheable = not any(i.get("format") == "mrs" for i in entries)
    if cacheable and current_build(root, fingerprint, entries, raw):
        status("Local MRS: unchanged inputs and verified outputs; skipped merge/compile")
        manifest = json.loads((root / "tools/third-party-mrs-provenance.json").read_text(encoding="utf-8"))
        notify(root, manifest["outputs"])
        return root
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="build-", dir=work) as folder:
        stage = Path(folder)
        (stage / "tools").mkdir()
        for relative, data in custom.items():
            target = stage / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        outputs = build(stage, entries, executable=str(exe), report_dir=stage,
                        pin_revisions=False, source_bytes=raw)
        if {item["path"] for item in outputs} != set(PROVIDERS.values()):
            raise RuntimeError("Unexpected local MRS outputs")
        for item in outputs:
            path = stage / item["path"]
            if not artifact_matches(path, item):
                raise RuntimeError("Local MRS verification failed")
        (stage / "local-mrs.yaml").write_text(override_yaml(root), encoding="utf-8")
        (stage / BUILD_STATE).write_text(json.dumps(fingerprint, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        manifest = json.loads((stage / "tools/third-party-mrs-provenance.json").read_text())
        paths = [i["source_snapshot_path"] for i in manifest["inputs"]]
        paths += ["tools/third-party-mrs-sha256.json", "tools/third-party-mrs-provenance.json",
                  "mrs-overlap.md", "mrs-skipped.md", "local-mrs.yaml"]
        paths += [item["path"] for item in outputs]
        # Publish state last; failed builds cannot mark inputs as current.
        paths.append(BUILD_STATE)
        paths = [p for p in paths if not (root / p).is_file() or
                 (root / p).read_bytes() != (stage / p).read_bytes()]
        publish(stage, root, paths, work)
        (root / ".local-mrs").touch(exist_ok=True)
        status(f"Local MRS: {len(selected)} sources, {len(paths)} changed files")
        notify(root, outputs)
        return root

def run(profile, *, on_notify=None, on_diagnostic=None):
    """Shared last-run diagnostics for GUI and scheduled execution."""
    base = workspace_path()
    base.mkdir(parents=True, exist_ok=True)
    # Serialize log creation with the build, so a competing GUI/scheduled
    # invocation cannot truncate the active run's diagnostics.
    with build_lock(base / "build.lock"):
        with toolkit_log.capture(toolkit_log.MRS):
            record = toolkit_log.emit

            def diagnostic(message):
                record(message)
                if on_diagnostic is not None:
                    on_diagnostic(message)

            def notified(pending):
                if pending:
                    record("MRS build valid; Controller pending: " + ", ".join(pending))
                else:
                    record("MRS build valid; Controller refresh complete or disabled")
                if on_notify is not None:
                    on_notify(pending)

            record(datetime.now().astimezone().isoformat())
            try:
                if profile is None:
                    profile = load_profile()
                selected, root, _ = validate(profile)
                record("Output: " + str(root))
                root.mkdir(parents=True, exist_ok=True)
                with build_workspace(root, already_locked=True) as work:
                    return _run(profile, selected, root, work, on_notify=notified,
                                on_diagnostic=diagnostic, on_status=record)
            except Exception as exc:
                record(f"Local MRS failed: {type(exc).__name__}: {exc}")
                raise


def cli(argv):
    import argparse
    parser = argparse.ArgumentParser(description="Build private local MRS without GUI")
    parser.add_argument("--mrs", action="store_true", required=True)
    parser.parse_args(argv)
    try:
        pending = []
        run(None, on_notify=pending.extend)
        return 3 if pending else 0
    except OSError:
        return 2
    except Exception:
        return 1
