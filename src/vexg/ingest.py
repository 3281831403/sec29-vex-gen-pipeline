"""Reading one raw VEX statement generation export line by line.

A line that fails any check is refused with one reason code and never
reaches the ledger; the remaining fields are copied as they arrived and
the risk weight is summed from the attribute rules.
"""

from __future__ import annotations

import re

from . import Meter

SEP = "|"
CUTS = (56, 30, 12)
STATUSES = ("affected", "not_affected", "fixed", "under_investigation")
JUSTIFY = ("component_not_present", "vulnerable_code_not_present",
           "vulnerable_code_not_in_execute_path",
           "vulnerable_code_cannot_be_controlled_by_adversary",
           "inline_mitigations_already_exist")
PRODUCT_RE = re.compile(r"^prod-[a-z][a-z0-9-]{1,18}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
COMPONENT_RE = re.compile(r"^[a-z0-9][a-z0-9+._-]{1,24}$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
ACTION_RE = re.compile(r"^[A-Za-z0-9 ._/>=<-]{1,40}$")
RANGE_RE = re.compile(r"^[-<>=0-9. ]{1,24}$")


def _unsupported(rec):
    """A claim that a component is unaffected needs one of the known reasons."""
    return rec["status"] == "not_affected" and rec["justification"] not in JUSTIFY


def _refuse(parts):
    if len(parts) != 9:
        return "shape"
    elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
        return "id"
    elif not PRODUCT_RE.match(parts[1]):
        return "product"
    elif not CVE_RE.match(parts[2]):
        return "cve"
    elif not COMPONENT_RE.match(parts[3]):
        return "component"
    elif not VERSION_RE.match(parts[4]):
        return "version"
    elif not RANGE_RE.match(parts[5]):
        return "range"
    elif parts[6] not in STATUSES:
        return "status"
    elif parts[7] not in JUSTIFY and parts[7] != "-":
        return "justify"
    elif not ACTION_RE.match(parts[8]):
        return "action"
    return ""


def _band(weight):
    critical, high, medium = CUTS
    if weight >= critical:
        return "critical"
    if weight >= high:
        return "high"
    if weight >= medium:
        return "medium"
    return "low"


def _score(rec):
    total = 0
    if rec["status"] == "affected":
        total += 42
    if rec["status"] == "under_investigation":
        total += 26
    if _unsupported(rec):
        total += 30
    if rec["status"] == "fixed" and rec["range"] == "-":
        total += 18
    if rec["action"] == "-" and rec["status"] in ("affected", "under_investigation"):
        total += 12
    return total


def _shape(parts):
    rec = {"id": int(parts[0])}
    rec["product"] = parts[1]
    rec["cve"] = parts[2]
    rec["component"] = parts[3]
    rec["version"] = parts[4]
    rec["range"] = parts[5]
    rec["status"] = parts[6]
    rec["justification"] = parts[7]
    rec["action"] = parts[8]
    return rec


def read(lines, meter=None):
    """Parse one export into records plus a refusal tally.

    Returns ``(records, refused, raw)`` where ``raw`` holds, in admission
    order, the exact original line behind every surviving record so the
    serialiser can replay the export byte for byte.
    """
    meter = Meter() if meter is None else meter
    records = []
    raw = []
    refused = {}
    for line in lines:
        meter.spend(1)
        parts = line.split(SEP)
        why = _refuse(parts)
        if why:
            refused[why] = refused.get(why, 0) + 1
            continue
        rec = _shape(parts)
        rec["weight"] = _score(rec)
        rec["band"] = _band(rec["weight"])
        records.append(rec)
        raw.append(line)
        meter.spend(1)
    return records, refused, raw
