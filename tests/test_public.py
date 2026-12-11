"""Public checks for the VEX statement generation ledger.

The export is generated from a fixed seed, so a red case is reproducible.  These
checks pin the contract the counted targets rest on: what a batch reports about
itself, what a bucket holds, how two questions about the same object stay
distinct, that the floor is inclusive, and that the published counters match the
rows actually handed back.
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vexg import BAND_AT, BANDS, GROUPS, Meter, index, pipeline  # noqa: E402

PACKAGE = "vexg"
GROUP = "product"
FACET = "status"
GROUPS_KEY = "products"
FACETS_KEY = "statuses"
TOP_KEY = "top_status"
SEED = 5
COUNT = 60
BAD = 20
CAPACITY = 3
EXPECTED_KEYS = {
    "records",
    "products",
    "refused",
    "asks",
    "rows",
    "bands",
    "statuses",
    "top_status",
    "cache",
}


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



def rows_of(state, spec):
    answer = pipeline.ask(state, spec)
    assert answer.get("ok") is True, answer
    return answer["rows"]


def test_batch_publishes_its_counters():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    summary = pipeline.summary(state)
    assert set(summary) == EXPECTED_KEYS
    assert summary["records"] == COUNT - BAD
    assert summary["refused"] == BAD
    assert sum(summary[FACETS_KEY].values()) == summary["records"]


def test_bucket_holds_every_id_of_its_object():
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    table = index.build(records, Meter())
    for name in GROUPS[:4]:
        wanted = sorted(rec["id"] for rec in records if rec[GROUP] == name)
        assert sorted(table["buckets"].get(name, [])) == wanted


def test_two_bands_of_one_object_are_not_merged():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), 2)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    name = GROUPS[4]
    first = spec_for(name, BANDS[0], "*", 0, 8)
    second = spec_for(name, BANDS[1], "*", 0, 8)
    assert rows_of(state, first) == ref_rows(records, first)
    assert rows_of(state, second) == ref_rows(records, second)
    assert rows_of(state, first) == ref_rows(records, first)


def test_floor_includes_records_on_the_boundary():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    for name in GROUPS[:2]:
        floor = min(rec["weight"] for rec in records if rec[GROUP] == name)
        spec = spec_for(name, "*", "*", floor, 40)
        rows = rows_of(state, spec)
        assert rows == ref_rows(records, spec)
        assert sum(row["hits"] for row in rows) == sum(
            1 for rec in records if rec[GROUP] == name)


def test_published_rows_match_the_answers():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    total = 0
    specs = specs_for(SEED, 4)
    for spec in specs:
        rows = rows_of(state, spec)
        assert rows == ref_rows(records, spec)
        total += len(rows)
    summary = pipeline.summary(state)
    assert summary["asks"] == 4
    assert summary["rows"] == total
    assert json.loads(pipeline.dump(state))["count"] == summary["records"]

