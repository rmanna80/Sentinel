"""Software bill of materials for a device, in CycloneDX 1.5 JSON.

Built from the software inventory Sentinel already holds, so it is exactly as complete as the last scan: OS
packages, Windows programs from the registry, and the Python and npm dependencies of the project folders the
agent was told about. It lists what is installed. It does not claim to list what is *used*, and it carries no
vulnerability verdicts (those live on the Vulnerabilities page, with their evidence).

A package URL (purl) is included only where the inventory's ecosystem maps to one unambiguously. Windows
programs read from the registry have no package coordinates, so they are listed by name, version and
publisher without one; inventing a purl there would make other tools match the wrong thing.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any
from urllib.parse import quote

from .. import __version__
from ..models import Device, SoftwareRecord

MAX_COMPONENTS = 50_000
_PEP503 = re.compile(r"[-_.]+")


def purl_for(ecosystem: str, name: str, version: str | None) -> str | None:
    """A package URL, or None when the ecosystem does not identify a package registry or distribution."""
    eco = ecosystem.strip()
    lowered = eco.lower()
    suffix = f"@{quote(version, safe='')}" if version else ""
    if lowered == "pypi":
        return f"pkg:pypi/{quote(_PEP503.sub('-', name).lower(), safe='')}{suffix}"
    if lowered == "npm":
        if name.startswith("@") and "/" in name:
            scope, _, rest = name.partition("/")
            return f"pkg:npm/{quote(scope.lower(), safe='')}/{quote(rest.lower(), safe='')}{suffix}"
        return f"pkg:npm/{quote(name.lower(), safe='')}{suffix}"
    distro, _, release = eco.partition(":")
    release = release.split(":", 1)[0]
    kinds = {"debian": ("deb", "debian"), "ubuntu": ("deb", "ubuntu"), "almalinux": ("rpm", "almalinux"),
             "rocky linux": ("rpm", "rocky")}
    if distro.lower() in kinds and release:
        kind, namespace = kinds[distro.lower()]
        return f"pkg:{kind}/{namespace}/{quote(name.lower(), safe='')}{suffix}?distro={namespace}-{quote(release, safe='.')}"
    return None


def build_sbom(device: Device, software: list[SoftwareRecord], generated_at: datetime) -> dict[str, Any]:
    components: list[dict[str, Any]] = []
    for item in software[:MAX_COMPONENTS]:
        purl = purl_for(item.ecosystem, item.name, item.version)
        is_os_package = purl is not None and purl.startswith(("pkg:deb/", "pkg:rpm/"))
        component: dict[str, Any] = {
            "type": "library" if purl and not is_os_package else "application",
            "name": item.name,
            "bom-ref": f"sentinel-software-{item.id}",
        }
        if item.version:
            component["version"] = item.version
        if item.publisher:
            component["supplier"] = {"name": item.publisher}
        if purl:
            component["purl"] = purl
        properties = [{"name": "sentinel:ecosystem", "value": item.ecosystem},
                      {"name": "sentinel:source", "value": item.source}]
        if item.location:
            properties.append({"name": "sentinel:location", "value": item.location})
        component["properties"] = properties
        components.append(component)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": generated_at.isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "Sentinel", "version": __version__}]},
            "component": {"type": "device", "name": device.name, "bom-ref": f"sentinel-device-{device.id}",
                          "properties": [{"name": "sentinel:os", "value": f"{device.os_name} {device.os_version}".strip()}]},
            "properties": [
                {"name": "sentinel:completeness",
                 "value": "Lists software found by the last scan of this device: OS packages, installed programs, and "
                          "dependencies of the project folders the agent was configured to read. Not a list of what is "
                          "loaded or used. Entries without a purl could not be tied to a package registry."},
                {"name": "sentinel:truncated", "value": str(len(software) > MAX_COMPONENTS).lower()},
            ],
        },
        "components": components,
    }
