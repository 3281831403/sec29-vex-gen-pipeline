"""End to end wiring for one VEX statement generation."""

from __future__ import annotations

import json

from . import BANDS, Meter
from .cache import Keeper
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 3
MAX_CAPACITY = 3
RAW_FIELDS = ("id", "product", "cve", "component", "version", "range",
              "status", "justification", "action")


def open_batch(lines, capacity=DEFAULT_CAPACITY):
    """Build the state one raw export is read into."""
    meter = Meter()
    records, refused, raw = ingest_mod.read(lines, meter)
    table = index_mod.build(records, meter)
    keeper = Keeper(min(MAX_CAPACITY, max(0, int(capacity))))
    return {
        "records": records,
        "raw": raw,
        "by_id": {rec["id"]: rec for rec in records},
        "index": table,
        "keeper": keeper,
        "meter": meter,
        "stats": {"lines": len(lines), "records": len(records),
                  "refused": refused, "asks": 0, "served": 0, "rows": 0},
    }


def ask(state, spec):
    """Answer one question.

    A question that fails validation is refused: it publishes no rows,
    touches neither the meter nor the answer keeper, and leaves the
    previously published counters and serialised bytes untouched.
    """
    ok, why = query_mod.check(spec)
    if not ok:
        return {"ok": False, "reason": why, "rows": []}
    rows = query_mod.run(state, spec, state["meter"])
    state["stats"]["asks"] += 1
    state["stats"]["served"] += 1
    state["stats"]["rows"] += len(rows)
    return {"ok": True, "reason": "", "rows": rows}


def summary(state):
    """Return the batch summary for one state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered summary for one state."""
    return report_mod.render(report_mod.build(state))


def _record_line(rec):
    return "|".join(str(rec[name]) for name in RAW_FIELDS)


def dump(state):
    """Serialise the batch as one deterministic, replayable payload.

    Each surviving record is written back as the exact nine-field line it
    was admitted from; the derived weight and band replay identically, so
    a byte-for-byte round trip restores the ledger one record at a time.
    """
    table = state["index"]
    payload = {
        "count": table["count"],
        "bands": {name: table["bands"][name] for name in BANDS},
        "statuses": {name: table["facets"].get(name, 0)
                     for name in sorted(table["facets"])},
        "records": [_record_line(rec) for rec in state["records"]],
    }
    return json.dumps(payload, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
