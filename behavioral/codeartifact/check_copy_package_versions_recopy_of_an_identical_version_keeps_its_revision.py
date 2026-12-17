"""copy-package-versions-recopy-of-an-identical-version-keeps-its-revision."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'copy-package-versions-recopy-of-an-identical-version-keeps-its-revision'
GROUP = 'copy'
SERVICES = ['codeartifact']

NS = "ledger"
PKG = "report-kit"
NOT_FOUND = "ResourceNotFoundException"
REVISION = re.compile(r"\S{1,50}")


def _undo(fn, *gone: str):
    """Wrap a delete so that only the listed not-found codes are swallowed."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _remove_domain(ca, domain: str) -> None:
    """Delete the domain; a Conflict means repository deletes are still settling, so back off."""
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == NOT_FOUND:
                return
            if code != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _revisions(ca, domain: str, repo: str, scope: dict) -> dict:
    """Every version in ``repo`` mapped to its revision, across all pages."""
    out = {}
    pages = ca.get_paginator("list_package_versions").paginate(
        domain=domain, repository=repo, **scope)
    for page in pages:
        for v in page["versions"]:
            out[v["version"]] = v["revision"]
    return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Re-copying a version the destination already holds unchanged succeeds without a new copy:
    beside a new version it is left out of the result, alone it is reported at its existing
    revision, and the destination keeps each version once at the source's revision and bytes.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-cpidem-")
    src = ctx.unique_name("sim2real-from-")
    dst = ctx.unique_name("sim2real-into-")
    marker = [{"key": "sim2real", "value": CHECK}]
    scope = {"format": "generic", "namespace": NS, "package": PKG}

    ca.create_domain(domain=domain, tags=marker)
    ctx.on_cleanup(lambda: _remove_domain(ca, domain))
    for repo in (src, dst):
        ca.create_repository(domain=domain, repository=repo, tags=marker)
        ctx.on_cleanup(_undo(
            lambda r=repo: ca.delete_repository(domain=domain, repository=r), NOT_FOUND))

    source_rev = {}
    for version in ("3.0.0", "3.1.0"):
        blob = f"{PKG} build {version}\n".encode()
        out = ca.publish_package_version(
            domain=domain, repository=src, packageVersion=version, assetContent=blob,
            assetName="kit.tar", assetSHA256=hashlib.sha256(blob).hexdigest(), **scope)
        rev = out["versionRevision"]
        assert isinstance(rev, str) and REVISION.fullmatch(rev), (
            f"publishing {version} returned revision {rev!r}, expected 1-50 non-space characters"
        )
        source_rev[version] = rev
    assert source_rev["3.0.0"] != source_rev["3.1.0"], (
        f"two different builds share revision {source_rev['3.0.0']!r}"
    )

    first = ca.copy_package_versions(
        domain=domain, sourceRepository=src, destinationRepository=dst,
        versions=["3.0.0"], **scope)
    assert first["successfulVersions"] == {
        "3.0.0": {"revision": source_rev["3.0.0"], "status": "Published"}
    } and first["failedVersions"] == {}, f"the first copy returned {first!r}"

    both = ca.copy_package_versions(
        domain=domain, sourceRepository=src, destinationRepository=dst,
        versions=["3.0.0", "3.1.0"], **scope)
    assert both["failedVersions"] == {}, (
        f"re-copying an identical version failed: {both['failedVersions']!r}"
    )
    assert both["successfulVersions"] == {
        "3.1.0": {"revision": source_rev["3.1.0"], "status": "Published"}
    }, (
        f"successfulVersions was {both['successfulVersions']!r}; expected only the new 3.1.0, "
        f"with the already-present identical 3.0.0 left out"
    )

    again = ca.copy_package_versions(
        domain=domain, sourceRepository=src, destinationRepository=dst,
        versions=["3.0.0"], **scope)
    assert again["failedVersions"] == {}, (
        f"repeating a copy of an identical version failed: {again['failedVersions']!r}"
    )
    assert again["successfulVersions"] == {
        "3.0.0": {"revision": source_rev["3.0.0"], "status": "Published"}
    }, (
        f"a lone repeat copy reported {again['successfulVersions']!r}, expected 3.0.0 at its "
        f"unchanged source revision"
    )

    held = _revisions(ca, domain, dst, scope)
    assert held == source_rev, (
        f"the destination holds {held!r}, expected exactly the source revisions {source_rev!r}"
    )
    served = ca.get_package_version_asset(
        domain=domain, repository=dst, packageVersion="3.0.0", asset="kit.tar", **scope)
    data = served["asset"].read()
    assert data == f"{PKG} build 3.0.0\n".encode(), (
        f"after the repeated copies 3.0.0 serves {data!r}"
    )
    assets = ca.list_package_version_assets(
        domain=domain, repository=dst, packageVersion="3.0.0", **scope)["assets"]
    assert [a["name"] for a in assets] == ["kit.tar"], (
        f"3.0.0 in the destination has assets {[a['name'] for a in assets]!r}, expected one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
