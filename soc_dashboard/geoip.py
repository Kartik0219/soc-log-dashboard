"""Tiny static IP -> location lookup used for the impossible-travel check.

A real deployment would call MaxMind GeoLite2 or a similar service. For
a portfolio-sized project that would mean either shipping a multi-MB
database or depending on a network call during tests — neither of which
is worth it for what is fundamentally a great-circle-distance calculation.
Instead we ship a small table of recognizable office/VPN egress IPs so
the detection logic (and its tests) stay fast, deterministic, and offline.
"""

from __future__ import annotations

import math

# IP -> (label, latitude, longitude)
_LOCATIONS: dict[str, tuple[str, float, float]] = {
    "203.0.113.10":  ("Melbourne, AU",      -37.8136, 144.9631),
    "203.0.113.20":  ("Sydney, AU",         -33.8688, 151.2093),
    "198.51.100.30": ("London, UK",          51.5072,  -0.1276),
    "198.51.100.40": ("New York, US",        40.7128,  -74.0060),
    "192.0.2.50":    ("Singapore, SG",        1.3521, 103.8198),
    "192.0.2.60":    ("Moscow, RU",           55.7558,  37.6173),
    "10.0.0.10":     ("Office VPN, Melbourne", -37.8136, 144.9631),
    "10.0.0.11":     ("Office VPN, Melbourne", -37.8136, 144.9631),
}

EARTH_RADIUS_KM = 6371.0


def lookup(ip: str) -> tuple[str, float, float] | None:
    """Return (label, lat, lon) for a known IP, or None if unrecognized."""
    return _LOCATIONS.get(ip)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two points, in kilometres."""
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(a))
