"""'Impossible travel' detection: the same account logging in from two
geographically distant locations faster than physical travel allows.

For each account we walk consecutive successful logons (4624) and
compute the great-circle distance between their source-IP locations and
the implied travel speed. Anything faster than commercial air travel is
treated as evidence the credential is being used from two places at
once — a classic compromised-account signal.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .. import geoip
from ..models import EVT_LOGON_SUCCESS, Alert, LogEvent

# A long-haul commercial flight averages ~900 km/h; we pad generously to
# ~1100 km/h so genuine travel (with time-zone/clock slop) doesn't trip
# the check, while anything faster is physically implausible.
MAX_PLAUSIBLE_KMH = 1100.0
MIN_DISTANCE_KM = 300.0   # ignore short hops — could be VPN exit-node noise
MIN_GAP = timedelta(minutes=1)  # avoid divide-by-near-zero on back-to-back logons


def detect(events: list[LogEvent]) -> list[Alert]:
    successes = [e for e in events if e.event_id == EVT_LOGON_SUCCESS and e.source_ip]
    by_account: dict[str, list[LogEvent]] = defaultdict(list)
    for e in successes:
        by_account[e.account].append(e)

    alerts = []
    for account, evts in by_account.items():
        evts.sort(key=lambda e: e.timestamp)
        for prev, curr in zip(evts, evts[1:]):
            prev_loc = geoip.lookup(prev.source_ip)
            curr_loc = geoip.lookup(curr.source_ip)
            if not prev_loc or not curr_loc or prev.source_ip == curr.source_ip:
                continue

            gap = curr.timestamp - prev.timestamp
            if gap < MIN_GAP:
                continue

            distance_km = geoip.haversine_km(prev_loc[1], prev_loc[2], curr_loc[1], curr_loc[2])
            if distance_km < MIN_DISTANCE_KM:
                continue

            speed_kmh = distance_km / (gap.total_seconds() / 3600)
            if speed_kmh <= MAX_PLAUSIBLE_KMH:
                continue

            severity = "high" if speed_kmh >= MAX_PLAUSIBLE_KMH * 3 else "medium"
            alerts.append(Alert(
                detector="impossible_travel",
                category="Impossible Travel",
                severity=severity,
                account=account,
                source_ip=curr.source_ip,
                summary=(
                    f"'{account}' logged in from {prev_loc[0]} and then {curr_loc[0]} "
                    f"{distance_km:.0f} km apart only {gap} later "
                    f"(implied speed ~{speed_kmh:,.0f} km/h)"
                ),
                first_seen=prev.timestamp,
                last_seen=curr.timestamp,
                evidence={
                    "from_location": prev_loc[0],
                    "from_ip": prev.source_ip,
                    "to_location": curr_loc[0],
                    "to_ip": curr.source_ip,
                    "distance_km": round(distance_km, 1),
                    "time_gap_minutes": round(gap.total_seconds() / 60, 1),
                    "implied_speed_kmh": round(speed_kmh, 1),
                },
            ))
    return alerts
