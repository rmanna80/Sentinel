"""Devices on the local network, as this computer already knows them.

Every operating system keeps a neighbour table: the hardware (MAC) address behind each local IP address it has
recently talked to. Reading that table is entirely passive. No packet is sent and nothing is scanned; a device
appears only if this computer has already exchanged traffic with it (the router always, a printer once you
have printed, a phone only if something reached it). That makes the list honest but incomplete, and the
finding text says so. A fuller picture needs an authorised discovery scan of a range you put in scope.

What is not claimed: who or what a device *is*. A MAC address identifies a network interface, can be changed,
and on phones and laptops is often randomised per network. The server stores what was seen and lets the owner
name it.
"""

from __future__ import annotations

import ipaddress
import json
import re

from sentinel_core.checks import Check, CheckContext, SkipCheck
from sentinel_core.commands import CommandSpec
from sentinel_core.models import CheckOutput, NeighborItem, Platform

from ...safe_commands import CommandFailed, CommandNotFound

BOTH = frozenset({Platform.WINDOWS, Platform.LINUX})
MAX_NEIGHBORS = 2000

IP_NEIGH = CommandSpec("ip.neigh", "ip", ("-j", "neigh", "show"), timeout=15)
IP_DEFAULT_ROUTE = CommandSpec("ip.route_default", "ip", ("-j", "route", "show", "default"), timeout=15)
IP6_DEFAULT_ROUTE = CommandSpec("ip.route6_default", "ip", ("-j", "-6", "route", "show", "default"), timeout=15)
ARP_TABLE = CommandSpec("arp.table", "arp", ("-a",), timeout=20)
# The whole IPv4 table, without a destination filter: `route print -4` is the documented form, and the default
# route is picked out of it below.
ROUTE_PRINT = CommandSpec("route.print_v4", "route", ("print", "-4"), timeout=20)

_MAC = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$")
_ARP_LINE = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\b")
_ARP_INTERFACE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+---\s+0x[0-9a-fA-F]+")
_ROUTE_DEFAULT = re.compile(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s", re.MULTILINE)


def normal_mac(value: str | None) -> str | None:
    """``AA-BB-CC-DD-EE-FF`` or ``aa:bb:..`` as lower-case colon form; None for anything else."""
    text = (value or "").strip().lower()
    return text.replace("-", ":") if _MAC.match(text) else None


def is_device_address(ip: str, mac: str) -> bool:
    """False for entries that are not a device: broadcast, multicast and unspecified addresses."""
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or int(mac[:2], 16) & 1:  # group (multicast) bit
        return False
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    return not (addr.is_multicast or addr.is_unspecified or addr.is_loopback
                or (addr.version == 4 and int(addr) == 0xFFFFFFFF))


def parse_ip_neigh(text: str) -> list[NeighborItem]:
    """``ip -j neigh show``: IPv4 and IPv6 neighbours. Entries with no hardware address (FAILED, INCOMPLETE)
    are attempts to reach something that did not answer, not devices."""
    try:
        rows = json.loads(text or "[]")
    except ValueError:
        return []
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        mac, ip = normal_mac(row.get("lladdr")), str(row.get("dst") or "")
        if mac is None or not is_device_address(ip, mac):
            continue
        state = row.get("state")
        state = "/".join(str(s) for s in state) if isinstance(state, list) else (str(state) if state else None)
        out.append(NeighborItem(ip=ip[:64], mac=mac, interface=(str(row.get("dev") or "") or None),
                                state=(state or "").lower()[:32] or None))
    return out


def parse_proc_arp(text: str) -> list[NeighborItem]:
    """``/proc/net/arp`` (IPv4 only), for systems without the ``ip`` tool. Flags 0x0 means incomplete."""
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6 or parts[2] == "0x0":
            continue
        mac = normal_mac(parts[3])
        if mac and is_device_address(parts[0], mac):
            out.append(NeighborItem(ip=parts[0], mac=mac, interface=parts[5]))
    return out


def parse_arp_a(text: str) -> list[NeighborItem]:
    """Windows ``arp -a``. Headings and the type column are translated on non-English systems, so only the
    address columns and the interface line's shape are relied on."""
    out, interface = [], None
    for line in text.splitlines():
        header = _ARP_INTERFACE.search(line)
        if header:
            interface = header.group(1)
            continue
        m = _ARP_LINE.match(line)
        if not m:
            continue
        mac = normal_mac(m.group(2))
        if mac and is_device_address(m.group(1), mac):
            out.append(NeighborItem(ip=m.group(1), mac=mac, interface=interface))
    return out


def parse_default_gateways(text: str) -> set[str]:
    """Gateway addresses from ``ip -j route show default``."""
    try:
        rows = json.loads(text or "[]")
    except ValueError:
        return set()
    return {str(r["gateway"]) for r in rows if isinstance(r, dict) and r.get("gateway")} if isinstance(rows, list) else set()


class NetworkNeighbors(Check):
    id = "net.neighbors"
    version = "1"
    title = "Devices seen on the local network"
    category = "network"
    platforms = BOTH
    # Every command the check may run. The agent refuses anything not listed here.
    commands = (IP_NEIGH, IP_DEFAULT_ROUTE, IP6_DEFAULT_ROUTE, ARP_TABLE, ROUTE_PRINT)
    data_collected = ("The IP and hardware (MAC) addresses of devices this computer has recently communicated with "
                      "on its own network, read from the operating system's neighbour table. Nothing is sent.")

    def run(self, ctx: CheckContext) -> CheckOutput:
        if ctx.host.os_family is Platform.WINDOWS:
            neighbors, gateways, source = self._windows(ctx)
        else:
            neighbors, gateways, source = self._linux(ctx)
        seen: dict[tuple[str, str], NeighborItem] = {}
        for n in neighbors:
            seen.setdefault((n.mac, n.ip), n.model_copy(update={"is_gateway": n.ip in gateways}))
        items = list(seen.values())[:MAX_NEIGHBORS]
        evidence = [ctx.evidence("metric", "neighbour table", {
            "source": source, "entries": len(items), "devices": len({n.mac for n in items}),
            "gateways": sorted(gateways),
            "limits": "Passive: lists only devices this computer has recently exchanged traffic with. "
                      + ("IPv6 neighbours are not read on Windows." if ctx.host.os_family is Platform.WINDOWS else ""),
        })]
        return CheckOutput(evidence=evidence, neighbors=items)

    def _linux(self, ctx: CheckContext) -> tuple[list[NeighborItem], set[str], str]:
        gateways: set[str] = set()
        try:
            neighbors = parse_ip_neigh(ctx.run(IP_NEIGH).stdout)
            source = "ip neigh"
            for spec in (IP_DEFAULT_ROUTE, IP6_DEFAULT_ROUTE):
                try:
                    gateways |= parse_default_gateways(ctx.run(spec).stdout)
                except (CommandFailed, CommandNotFound):
                    pass
        except (CommandFailed, CommandNotFound):
            try:
                neighbors = parse_proc_arp(ctx.read_text("/proc/net/arp", 512 * 1024))
            except OSError as exc:
                raise SkipCheck("The neighbour table could not be read (no `ip` tool and no /proc/net/arp).") from exc
            source = "/proc/net/arp"
        return neighbors, gateways, source

    def _windows(self, ctx: CheckContext) -> tuple[list[NeighborItem], set[str], str]:
        try:
            neighbors = parse_arp_a(ctx.run(ARP_TABLE).stdout)
        except (CommandFailed, CommandNotFound) as exc:
            raise SkipCheck("The ARP table could not be read (arp.exe did not run).") from exc
        gateways: set[str] = set()
        try:
            gateways = set(_ROUTE_DEFAULT.findall(ctx.run(ROUTE_PRINT).stdout))
        except (CommandFailed, CommandNotFound):
            pass
        return neighbors, gateways, "arp -a"
