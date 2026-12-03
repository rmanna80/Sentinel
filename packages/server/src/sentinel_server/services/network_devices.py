"""The inventory of devices each enrolled computer has seen on its own network.

Fed by the agent's ``net.neighbors`` check, which reads the operating system's neighbour table and sends
nothing on the network. The first reading for an observer is its **baseline**: everything in it is recorded
quietly, because a list of thirty "new device" alerts on day one teaches the owner to ignore them. After that,
an address not seen before raises one notification.

Limits, stated in the product as well: the table only holds devices the observer has recently exchanged
traffic with, so absence proves nothing; a MAC address can be changed, so a familiar address is not proof of a
familiar device; and a phone using a random address per network looks new when that address rotates.
"""

from __future__ import annotations

from sentinel_core.models import NeighborItem
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Device, NetworkDevice, now
from .app_settings import get_setting
from .notify import notify

MAX_IPS_PER_DEVICE = 8


def is_randomized(mac: str) -> bool:
    """True when the locally-administered bit is set: the address was assigned by software, not a maker."""
    return bool(int(mac[:2], 16) & 0b10)


def record_neighbors(db: Session, observer: Device, neighbors: list[NeighborItem], *, limit: int) -> list[NetworkDevice]:
    """Fold one reading of the neighbour table into the inventory. Returns the devices that are new."""
    by_mac: dict[str, list[NeighborItem]] = {}
    for n in neighbors:
        by_mac.setdefault(n.mac, []).append(n)
    if not by_mac:
        return []
    known = {d.mac: d for d in db.execute(
        select(NetworkDevice).where(NetworkDevice.device_id == observer.id)).scalars()}
    first_reading = not known
    seen_at = now()
    fresh: list[NetworkDevice] = []
    for mac, items in by_mac.items():
        ips = list(dict.fromkeys(i.ip for i in items))
        row = known.get(mac)
        if row is None:
            if len(known) + len(fresh) >= limit:
                continue
            row = NetworkDevice(device_id=observer.id, mac=mac, ips=ips[:MAX_IPS_PER_DEVICE], randomized=is_randomized(mac),
                                in_baseline=first_reading, first_seen=seen_at, last_seen=seen_at, times_seen=1)
            db.add(row)
            fresh.append(row)
        else:
            row.ips = list(dict.fromkeys([*ips, *row.ips]))[:MAX_IPS_PER_DEVICE]
            row.last_seen = seen_at
            row.times_seen += 1
        row.interface = items[0].interface
        row.state = items[0].state
        row.is_gateway = any(i.is_gateway for i in items)
    db.flush()
    if first_reading or not get_setting(db, "notifications").get("new_network_devices", True):
        return [] if first_reading else fresh
    for row in fresh:
        where = ", ".join(row.ips[:2])
        caveat = (" Its address is a random one assigned by software, which phones and laptops use for privacy, so "
                  "this may be a device you already know." if row.randomized else "")
        notify(db, severity="medium", kind="network", force=True,
               title=f"New device on {observer.name}'s network: {where}",
               body=(f"{observer.name} exchanged traffic with a device it has not seen before "
                     f"(hardware address {row.mac}, IP {where}).{caveat} If you recognise it, name it on the Network "
                     "page; if you do not, check your router's list of connected devices."),
               link="/network?tab=devices", dedupe_key=f"netdev:{observer.id}:{row.mac}")
    return fresh


def counts(db: Session, observer_id: int) -> dict[str, int]:
    total = db.execute(select(func.count(NetworkDevice.id)).where(NetworkDevice.device_id == observer_id)).scalar_one()
    unnamed = db.execute(select(func.count(NetworkDevice.id)).where(
        NetworkDevice.device_id == observer_id, NetworkDevice.label.is_(None), NetworkDevice.trusted.is_(False),
        NetworkDevice.in_baseline.is_(False))).scalar_one()
    return {"total": total, "new_unreviewed": unnamed}
