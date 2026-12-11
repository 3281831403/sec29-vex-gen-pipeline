"""Bench for sec29-vex-gen-pipeline: every target next to its threshold.

Run from the repo root:  python tools/bench.py
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "src"))

from vexg import BAND_AT, BANDS, GROUPS, pipeline  # noqa: E402

PACKAGE = "vexg"
GROUP = "product"
FACET = "status"
GROUPS_KEY = "products"
FACETS_KEY = "statuses"
TOP_KEY = "top_status"
SEED = 7
LARGE_SEED = 17
ASK_SEED = 31
CORPUS = 240
BAD = 20
ASKS = 22
CAPACITY = 3
LARGE_CORPUS = 2400
LARGE_BAD = 200
LARGE_ASKS = 200
BUDGET_INTAKE = 749
BUDGET_ASKS = 267
BUDGET_NARROW = 13
BUDGET_INTAKE_LARGE = 7481
BUDGET_ASKS_LARGE = 25653
CAP_BYTES = 19853
CAP_BYTES_LARGE = 199445

SEP = "|"
FIELDS = ("id", "product", "cve", "component", "version", "range", "status", "justification", "action")
REASONS = ("shape", "id", "product", "cve", "component", "version", "range", "status", "justify", "action")
FACET_VALUES = ("affected", "not_affected", "fixed", "under_investigation")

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

STATUS_VALUES = ("affected", "not_affected", "fixed", "under_investigation")
JUSTIFY_VALUES = ("component_not_present", "vulnerable_code_not_present",
                  "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary",
                  "inline_mitigations_already_exist")
COMPONENTS = ("openssl", "libxml2", "zlib", "curl", "busybox", "openssh")
RANGES = ("<2.0.0", ">=1.0.0 <1.4.2", "-", ">=3.0.0", "<=1.9.9")
ACTIONS = ("patch to 1.4.2", "upgrade to 2.0.0", "-", "backport fix", "disable feature")

def sample(rng, pos):
    status = rng.choice(STATUS_VALUES)
    if status == "not_affected":
        justification = rng.choice(JUSTIFY_VALUES)
    else:
        justification = "-"
    return {
        "product": GROUPS[pos % len(GROUPS)],
        "cve": "CVE-2026-%04d" % rng.randrange(100, 9999),
        "component": rng.choice(COMPONENTS),
        "version": "%d.%d.%d" % (rng.randrange(0, 4), rng.randrange(0, 12), rng.randrange(0, 9)),
        "range": rng.choice(RANGES),
        "status": status,
        "justification": justification,
        "action": rng.choice(ACTIONS),
    }

def mangle(reason, fields):
    if reason == "shape":
        fields = dict(fields)
        del fields["range"]
        return fields
    if reason == "id":
        return dict(fields, id="0")
    if reason == "product":
        return dict(fields, product="Prod Router")
    if reason == "cve":
        return dict(fields, cve="CVE-26-12")
    if reason == "component":
        return dict(fields, component="Open SSL")
    if reason == "version":
        return dict(fields, version="1.2")
    if reason == "range":
        return dict(fields, range=">=1.0.0 <1.4.2 &&")
    if reason == "status":
        return dict(fields, status="maybe")
    if reason == "justify":
        return dict(fields, justification="trust_me")
    if reason == "action":
        return dict(fields, action="patch; reboot")
    raise KeyError(reason)


def render(fields):
    return SEP.join(str(fields[name]) for name in FIELDS if name in fields)


def make_lines(seed, count, bad_count):
    rng = random.Random(seed)
    lines = []
    good = count - bad_count
    for pos in range(good):
        fields = sample(rng, pos)
        fields["id"] = str(pos + 1)
        lines.append(render(fields))
    for pos in range(bad_count):
        fields = sample(rng, good + pos)
        fields["id"] = str(good + pos + 1)
        reason = REASONS[pos % len(REASONS)]
        lines.append(render(mangle(reason, fields)))
    return lines


def spec_for(name, band, facet, floor, limit):
    return {GROUP: name, "band": band, "facet": facet,
            "floor": floor, "limit": limit}


def specs_for(seed, count):
    rng = random.Random(seed)
    out = []
    for pos in range(count):
        out.append(spec_for(
            GROUPS[pos % len(GROUPS)],
            rng.choice(BANDS + ("*",)),
            rng.choice(FACET_VALUES + ("*",)),
            rng.choice((0, 1, 2, 3, 5)),
            rng.choice((1, 2, 4, 7)),
        ))
    return out


CUTS = (56, 30, 12)

def ref_band(weight):
    if weight >= CUTS[0]:
        return "critical"
    if weight >= CUTS[1]:
        return "high"
    if weight >= CUTS[2]:
        return "medium"
    return "low"


def ref_score(rec):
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


def ref_parse(lines):
    records = []
    refused = {}
    for raw in lines:
        parts = raw.split(SEP)
        reason = ""
        if len(parts) != 9:
            reason = "shape"
        elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
            reason = "id"
        elif not PRODUCT_RE.match(parts[1]):
            reason = "product"
        elif not CVE_RE.match(parts[2]):
            reason = "cve"
        elif not COMPONENT_RE.match(parts[3]):
            reason = "component"
        elif not VERSION_RE.match(parts[4]):
            reason = "version"
        elif not RANGE_RE.match(parts[5]):
            reason = "range"
        elif parts[6] not in STATUSES:
            reason = "status"
        elif parts[7] not in JUSTIFY and parts[7] != '-':
            reason = "justify"
        elif not ACTION_RE.match(parts[8]):
            reason = "action"
        if reason:
            refused[reason] = refused.get(reason, 0) + 1
            continue
        rec = {"id": int(parts[0])}
        rec["product"] = parts[1]
        rec["cve"] = parts[2]
        rec["component"] = parts[3]
        rec["version"] = parts[4]
        rec["range"] = parts[5]
        rec["status"] = parts[6]
        rec["justification"] = parts[7]
        rec["action"] = parts[8]
        rec["weight"] = ref_score(rec)
        rec["band"] = ref_band(rec["weight"])
        records.append(rec)
    return records, refused


def ref_bands(records):
    counts = {name: 0 for name in BANDS}
    for rec in records:
        counts[rec["band"]] += 1
    return counts


def ref_facets(records):
    counts = {}
    for rec in records:
        counts[rec[FACET]] = counts.get(rec[FACET], 0) + 1
    return counts


def ref_top(records):
    counts = ref_facets(records)
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def row_key(row):
    return (-row['worst'], -row['hits'], row['product'])


def ref_rows(records, spec):
    names = GROUPS if spec[GROUP] == "*" else (spec[GROUP],)
    cells = {}
    for name in names:
        for rec in records:
            if rec[GROUP] != name:
                continue
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec[FACET] != spec["facet"]:
                continue
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {GROUP: name, "band": rec["band"],
                                              "hits": 1, "worst": rec["weight"]}
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=row_key)
    return rows[: spec["limit"]]



def mark(value, limit):
    return "ok" if value <= limit else "over"


def main():
    lines = make_lines(SEED, CORPUS, BAD)
    state = pipeline.open_batch(lines, CAPACITY)
    records, refused = ref_parse(lines)
    intake = state["meter"].units
    specs = specs_for(ASK_SEED, ASKS)
    wrong = 0
    for spec in specs:
        answer = pipeline.ask(state, spec)
        if answer["rows"] != ref_rows(records, spec):
            wrong += 1
    ask_units = state["meter"].units - intake
    narrow = pipeline.open_batch(list(lines), CAPACITY)
    floor = narrow["meter"].units
    pipeline.ask(narrow, spec_for(GROUPS[3], "*", "*", 0, 1))
    narrow_units = narrow["meter"].units - floor
    data = pipeline.dump(state)
    summary = pipeline.summary(state)
    seen = []
    for capacity in (0, 1, 3):
        probe = pipeline.open_batch(list(lines), capacity)
        seen.append([pipeline.ask(probe, spec)["rows"] for spec in specs[:4]])
    expected = [ref_rows(records, spec) for spec in specs[:4]]
    stable = seen[0] == seen[1] == seen[2] == expected
    again = pipeline.open_batch(list(lines), CAPACITY)
    plain = pipeline.dump(again)
    for spec in specs[:6]:
        pipeline.ask(again, spec)
    payload = json.loads(data)
    canonical = set(payload) == {"count", "bands", FACETS_KEY, "records"}
    ordered = (list(payload.get("bands", {})) == sorted(payload.get("bands", {}))
               and list(payload.get(FACETS_KEY, {})) == sorted(payload.get(FACETS_KEY, {})))
    settled = pipeline.dump(again) == plain and canonical and ordered
    large_lines = make_lines(LARGE_SEED, LARGE_CORPUS, LARGE_BAD)
    large = pipeline.open_batch(large_lines, CAPACITY)
    large_intake = large["meter"].units
    for spec in specs_for(ASK_SEED, LARGE_ASKS):
        pipeline.ask(large, spec)
    large_ask_units = large["meter"].units - large_intake
    large_bytes = len(pipeline.dump(large))
    print("sec29-vex-gen-pipeline bench")
    print("lines=%d bad=%d accepted=%d refused=%d"
          % (len(lines), BAD, len(records), sum(refused.values())))
    print("intake=%d  cap=%d  %s" % (intake, BUDGET_INTAKE, mark(intake, BUDGET_INTAKE)))
    print("asks=%d  cap=%d  %s" % (ask_units, BUDGET_ASKS, mark(ask_units, BUDGET_ASKS)))
    print("narrow=%d  cap=%d  %s"
          % (narrow_units, BUDGET_NARROW, mark(narrow_units, BUDGET_NARROW)))
    print("dump=%d  cap=%d  %s" % (len(data), CAP_BYTES, mark(len(data), CAP_BYTES)))
    print("accuracy=%d/%d questions" % (ASKS - wrong, ASKS))
    print("consistency=%s" % ("ok" if stable else "bad"))
    print("determinism=%s" % ("ok" if settled else "bad"))
    print("summary_keys=%d/%d" % (len(summary), 9))
    print("large_intake=%d  cap=%d  %s"
          % (large_intake, BUDGET_INTAKE_LARGE, mark(large_intake, BUDGET_INTAKE_LARGE)))
    print("large_asks=%d  cap=%d  %s"
          % (large_ask_units, BUDGET_ASKS_LARGE, mark(large_ask_units, BUDGET_ASKS_LARGE)))
    print("large_dump=%d  cap=%d  %s"
          % (large_bytes, CAP_BYTES_LARGE, mark(large_bytes, CAP_BYTES_LARGE)))
    print("dump_keys=%s" % sorted(json.loads(data)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
