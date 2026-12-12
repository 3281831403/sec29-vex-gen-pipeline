"""Validating and answering one question."""

from __future__ import annotations

from . import BAND_AT, BANDS, GROUPS, Meter

KEYS = ("product", "band", "facet", "floor", "limit")
FACET_VALUES = ("affected", "not_affected", "fixed", "under_investigation")


def check(spec):
    """Return (ok, reason); a refused question touches nothing."""
    if not isinstance(spec, dict) or set(spec) != set(KEYS):
        return False, "shape"
    group = spec["product"]
    band = spec["band"]
    facet = spec["facet"]
    floor = spec["floor"]
    limit = spec["limit"]
    if not isinstance(group, str) or (group != "*" and group not in GROUPS):
        return False, "group"
    if not isinstance(band, str) or (band != "*" and band not in BANDS):
        return False, "band"
    if not isinstance(facet, str) or (facet != "*" and facet not in FACET_VALUES):
        return False, "facet"
    if not isinstance(floor, int) or isinstance(floor, bool) or not 0 <= floor <= 130:
        return False, "floor"
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 40:
        return False, "limit"
    return True, ""


def _signature(spec):
    return (spec["product"], spec["band"], spec["facet"],
            spec["floor"], spec["limit"])


def run(state, spec, meter):
    """Return the rows one question asks for."""
    key = _signature(spec)
    kept = state["keeper"].get(key)
    if kept is not None:
        return [dict(row) for row in kept]
    names = GROUPS if spec["product"] == "*" else (spec["product"],)
    cells = {}
    for name in names:
        for record_id in state["index"]["buckets"].get(name, ()):
            meter.spend(1)
            rec = state["by_id"][record_id]
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec["status"] != spec["facet"]:
                continue
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {
                    "product": name, "band": rec["band"],
                    "hits": 1, "worst": rec["weight"]}
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    meter.spend(1)
    rows = list(cells.values())
    rows.sort(key=lambda row: (-row["worst"], -row["hits"], row["product"]))
    rows = rows[: spec["limit"]]
    state["keeper"].put(key, [dict(row) for row in rows])
    return rows
