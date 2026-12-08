"""IPv4 host-list compiler with an explicit Spamhaus DROP CIDR parser."""
import ipaddress
import json
import re
import subprocess
import toolkit_log
from pathlib import Path

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
SPAMHAUS_URL = "https://www.spamhaus.org/drop/drop_v4.json"
IP_TARGET = "rules/security/mrs/combined-ip.mrs"


def parse_ip_rules(raw, *, feodo=False):
    text = raw.decode("utf-8-sig")
    values = set()
    excluded = []
    count = 0
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        address = ipaddress.IPv4Address(value)
        count += 1
        if not address.is_global or address.is_multicast or address.is_reserved:
            excluded.append(str(address))
            continue
        values.add(f"{address}/32")
    if feodo:
        # A successful empty feed is distinct from HTML, truncation, or errors.
        footer = re.search(r"(?m)^# END (\d+) entries\s*\Z", text)
        if ("abuse.ch Feodo Tracker Botnet C2 IP Blocklist" not in text
                or not footer or int(footer.group(1)) != count):
            raise ValueError("Invalid or incomplete Feodo recommended feed")
    elif not values:
        raise ValueError("No globally routable addresses in IP source")
    return values, excluded


def parse_spamhaus_drop(raw):
    """Validate JSONL rows and trailing metadata; preserve original CIDRs."""
    rows = [json.loads(line) for line in raw.decode("utf-8-sig").splitlines() if line.strip()]
    if len(rows) < 2 or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Invalid or empty Spamhaus DROP feed")
    meta = rows[-1]
    if (not meta.get("type") or "cidr" in meta
            or type(meta.get("timestamp")) not in (int, float)
            or meta["timestamp"] <= 0
            or not isinstance(meta.get("copyright"), str) or not meta["copyright"].strip()
            or ("records" in meta and (type(meta["records"]) is not int or meta["records"] != len(rows) - 1))):
        raise ValueError("Invalid or incomplete Spamhaus DROP metadata")
    values = set()
    for row in rows[:-1]:
        if row.get("type") is not None or not isinstance(row.get("cidr"), str) or "/" not in row["cidr"]:
            raise ValueError("Invalid Spamhaus DROP network record")
        network = ipaddress.IPv4Network(row["cidr"], strict=True)
        if (network.prefixlen < 8 or not network.is_global or network.is_multicast
                or network.is_reserved or network.network_address.is_multicast
                or network.broadcast_address.is_multicast
                or network.network_address.is_reserved or network.broadcast_address.is_reserved):
            raise ValueError("Non-global or overly broad Spamhaus DROP network")
        values.add(str(network))
    return values, []


def build_ip_mrs(root, rules, executable="./mihomo"):
    if not rules:
        raise ValueError("Empty combined security IP rules")
    target = Path(root) / IP_TARGET
    target.parent.mkdir(parents=True, exist_ok=True)
    source = target.with_suffix(".source.tmp")
    pending = target.with_suffix(".mrs.tmp")
    try:
        source.write_text("\n".join(sorted(rules, key=lambda x: (int(ipaddress.IPv4Network(x).network_address), ipaddress.IPv4Network(x).prefixlen))) + "\n",
                          encoding="utf-8")
        toolkit_log.run_logged([executable, "convert-ruleset", "ipcidr", "text",
                        str(source), str(pending)], check=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if not pending.is_file() or pending.stat().st_size < 8:
            raise RuntimeError("Missing combined IP MRS")
        pending.replace(target)
        return target
    finally:
        source.unlink(missing_ok=True)
        pending.unlink(missing_ok=True)
