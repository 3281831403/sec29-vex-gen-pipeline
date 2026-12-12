"""Turning one batch state into the published summary."""

from __future__ import annotations


def _top(counts):
    """Most frequent facet value, ties broken by the facet name."""
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def build(state):
    """Return the published summary for one batch state."""
    table = state["index"]
    stats = state["stats"]
    statuses = dict(table["facets"])
    bands = {name: table["bands"][name] for name in sorted(table["bands"])}
    return {
        "records": table["count"],
        "products": len(table["buckets"]),
        "refused": sum(stats["refused"].values()),
        "asks": stats["asks"],
        "rows": stats["rows"],
        "bands": bands,
        "statuses": {name: statuses[name] for name in sorted(statuses)},
        "top_status": _top(statuses),
        "cache": state["keeper"].stats(),
    }


def render(summary):
    """Render the summary as stable text lines."""
    lines = ["records=%d" % summary["records"],
             "products=%d" % summary["products"],
             "refused=%d" % summary["refused"],
             "asks=%d" % summary["asks"],
             "rows=%d" % summary["rows"]]
    for band, count in summary["bands"].items():
        lines.append("band:%s=%d" % (band, count))
    for name, count in summary["statuses"].items():
        lines.append("facet:%s=%d" % (name, count))
    lines.append("top_status=%s" % summary["top_status"])
    cache = summary["cache"]
    lines.append("cache=%d/%d/%d/%d" % (cache["hits"], cache["misses"],
                                        cache["evictions"], cache["held"]))
    return "\n".join(lines)
