"""VEX statement generation ledger.

Stages exchange plain dicts; the shapes below are the frozen contract.

    Record = {"id": int, "product": str, "status": str, ..., "weight": int, "band": str}
    Row    = {"product": str, "band": str, "hits": int, "worst": int}
    Spec   = {"product": str, "band": str, "facet": str, "floor": int, "limit": int}

One line is one audited object; the weight is the sum of the risk points its
attributes earn, and the band is that weight cut at fixed thresholds.  Rows
answer one question by grouping the surviving records by object and band.

Every stage bills abstract work units for what it touches.  A caller may hand
in a :class:`Meter`; without one the stage keeps a throw-away counter, so two
passes over one export bill the same.
"""

from __future__ import annotations

__all__ = ["BANDS", "BAND_AT", "GROUPS", "Meter"]

BANDS = ("critical", "high", "medium", "low")

BAND_AT = {name: position for position, name in enumerate(BANDS)}

GROUPS = (
    "prod-router",
    "prod-agent",
    "prod-gw",
    "prod-dns",
    "prod-dhcp",
    "prod-vpn",
    "prod-nat",
    "prod-lb",
    "prod-mesh",
    "prod-cache",
    "prod-db",
    "prod-queue",
    "prod-store",
    "prod-auth",
    "prod-log",
    "prod-metrics",
    "prod-ci",
    "prod-registry",
    "prod-backup",
    "prod-print"
)


class Meter:
    """Counts abstract work units billed by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def spend(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Meter(units=%d)" % self.units
