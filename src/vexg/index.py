"""Grouping one ledger by its object and its facet."""

from __future__ import annotations

from . import BANDS, Meter


def build(records, meter=None):
    """Return the lookup table the later stages read."""
    meter = Meter() if meter is None else meter
    buckets = {}
    bands = {name: 0 for name in BANDS}
    facets = {}
    for rec in records:
        meter.spend(1)
        bucket = buckets.get(rec["product"])
        if bucket is None:
            buckets[rec["product"]] = [rec["id"]]
        else:
            bucket.append(rec["id"])
        bands[rec["band"]] += 1
        facets[rec["status"]] = facets.get(rec["status"], 0) + 1
    return {
        "buckets": buckets,
        "bands": bands,
        "facets": facets,
        "count": len(records),
    }
