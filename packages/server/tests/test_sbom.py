"""CycloneDX export of a device's software inventory."""

from __future__ import annotations

from sentinel_server.db import session_scope
from sentinel_server.models import SoftwareRecord
from sentinel_server.services.sbom import purl_for


def test_purls_are_only_built_where_the_ecosystem_identifies_a_package():
    assert purl_for("PyPI", "Django_REST.framework", "3.15.1") == "pkg:pypi/django-rest-framework@3.15.1"
    assert purl_for("npm", "@Angular/Core", "17.0.0") == "pkg:npm/%40angular/core@17.0.0"
    assert purl_for("npm", "left-pad", None) == "pkg:npm/left-pad"
    assert purl_for("Debian:12", "openssl", "3.0.11-1~deb12u2") == "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12"
    assert purl_for("Ubuntu:24.04:LTS", "libc6", "2.39-0ubuntu8") == "pkg:deb/ubuntu/libc6@2.39-0ubuntu8?distro=ubuntu-24.04"
    assert purl_for("Rocky Linux:9", "bash", "0:5.1.8-9.el9") == "pkg:rpm/rocky/bash@0%3A5.1.8-9.el9?distro=rocky-9"
    assert purl_for("windows-registry", "7-Zip 23.01 (x64)", "23.01") is None  # no registry: no invented coordinates
    assert purl_for("gentoo:unknown", "x", "1") is None and purl_for("os", "Windows 11", "24H2") is None


def test_export_lists_present_software_and_says_what_it_does_not_cover(make_agent, browser, anon):
    agent = make_agent([])
    with session_scope() as db:
        for name, version, eco, publisher, present in (
                ("requests", "2.32.0", "PyPI", None, True),
                ("7-Zip 23.01 (x64)", "23.01", "windows-registry", "Igor Pavlov", True),
                ("openssl", "3.0.11", "Debian:12", None, True), ("removed-tool", "1.0", "PyPI", None, False)):
            db.add(SoftwareRecord(device_id=agent.device_id, name=name, version=version, ecosystem=eco, source="test",
                                  publisher=publisher, is_present=present, location="C:\\proj" if eco == "PyPI" else ""))
    r = browser.get(f"/api/devices/{agent.device_id}/sbom")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    assert 'filename="sentinel-sbom-' in r.headers["content-disposition"]
    doc = r.json()
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5" and doc["serialNumber"].startswith("urn:uuid:")
    by_name = {c["name"]: c for c in doc["components"]}
    assert set(by_name) == {"requests", "7-Zip 23.01 (x64)", "openssl"}  # the removed program is not listed
    assert by_name["requests"]["purl"] == "pkg:pypi/requests@2.32.0" and by_name["requests"]["type"] == "library"
    assert "purl" not in by_name["7-Zip 23.01 (x64)"] and by_name["7-Zip 23.01 (x64)"]["supplier"] == {"name": "Igor Pavlov"}
    assert by_name["openssl"]["type"] == "application" and by_name["openssl"]["purl"].startswith("pkg:deb/debian/openssl@")
    assert len({c["bom-ref"] for c in doc["components"]}) == 3
    notes = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert "Not a list of what is loaded or used" in notes["sentinel:completeness"]
    assert notes["sentinel:truncated"] == "false"
    assert "sbom.exported" in [e["action"] for e in browser.get("/api/audit", params={"limit": 5}).json()["items"]]
    assert browser.get("/api/devices/99999/sbom").status_code == 404
    anon.cookies.clear()
    assert anon.get(f"/api/devices/{agent.device_id}/sbom").status_code == 401
