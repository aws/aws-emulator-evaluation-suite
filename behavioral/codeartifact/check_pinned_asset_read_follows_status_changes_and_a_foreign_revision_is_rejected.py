"""pinned-asset-read-follows-status-changes-and-a-foreign-revision-is-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pinned-asset-read-follows-status-changes-and-a-foreign-revision-is-rejected"
GROUP = "generic-assets"
SERVICES = ["codeartifact"]

_LABEL = [{"key": "sim2real", "value": CHECK}]
_NS = "statusrev"
_PINNED = "3.1.0"
_SIBLING = "3.2.0"
_ASSET = "payload.dat"
_BYTES = {_PINNED: b"pinned version payload \x10\x20\n", _SIBLING: b"sibling version payload\n"}


def _refused(fn) -> tuple:
    """(code, message) of the refusal ``fn()`` raises; a success is a failure of the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _undo(fn, *gone: str):
    """Cleanup that runs ``fn`` and accepts only the resource's own not-found codes."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _drop_domain(ca, domain: str) -> None:
    """DeleteDomain, waiting out a repository delete the domain still counts (bounded backoff)."""
    pause = 1.0
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _not_latest(sent: str, current: str) -> tuple:
    return (
        "ConflictException",
        "Requested versionRevision is not the latest versionRevision in package. "
        f"versionRevision = '{sent}', packageVersionRevision = '{current}'.",
    )


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A status change keeps a version's revision, so a read pinned to it serves the asset through
    Unlisted, Archived and back to Published, while a revision issued to a sibling version is
    refused with ConflictException naming both revisions.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-stat-").lower()
    repo = ctx.unique_name("sim2real-statrev-")
    package = ctx.unique_name("blob-")
    coords = {"domain": domain, "repository": repo, "format": "generic", "namespace": _NS,
              "package": package}

    ca.create_domain(domain=domain, tags=_LABEL)
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    ca.create_repository(domain=domain, repository=repo, tags=_LABEL)
    ctx.on_cleanup(_undo(lambda: ca.delete_repository(domain=domain, repository=repo),
                         "ResourceNotFoundException"))

    revisions = {}
    for version, content in _BYTES.items():
        out = ca.publish_package_version(
            packageVersion=version, assetName=_ASSET, assetContent=content,
            assetSHA256=hashlib.sha256(content).hexdigest(), **coords)
        assert out["status"] == "Published", f"{version} published as {out['status']!r}"
        revision = out["versionRevision"]
        assert re.fullmatch(r"\S{1,50}", revision), (
            f"{version} was issued revision {revision!r}, expected 1 to 50 non-space characters")
        revisions[version] = revision
    mine, foreign = revisions[_PINNED], revisions[_SIBLING]
    assert mine != foreign, f"two versions share revision {mine!r}"

    status = "Published"
    for target in ("Unlisted", "Archived", "Published"):
        changed = ca.update_package_versions_status(
            versions=[_PINNED], expectedStatus=status, targetStatus=target, **coords)
        assert changed["failedVersions"] == {}, (
            f"{status} -> {target} failed: {changed['failedVersions']!r}")
        moved = changed["successfulVersions"]
        assert moved == {_PINNED: {"revision": mine, "status": target}}, (
            f"{status} -> {target} reported {moved!r}, expected revision {mine!r} kept")
        status = target

        described = ca.describe_package_version(packageVersion=_PINNED, **coords)["packageVersion"]
        assert (described["status"], described["revision"]) == (target, mine), (
            f"after -> {target} the version reads {described['status']!r} at revision "
            f"{described['revision']!r}, expected {target!r} at {mine!r}")

        served = ca.get_package_version_asset(
            packageVersion=_PINNED, asset=_ASSET, packageVersionRevision=mine, **coords)
        body = served["asset"].read()
        assert body == _BYTES[_PINNED], (
            f"in {target} the pinned read served {len(body)} bytes "
            f"(sha256 {hashlib.sha256(body).hexdigest()}) instead of the published asset")
        assert served["packageVersionRevision"] == mine, (
            f"in {target} the pinned read names revision {served['packageVersionRevision']!r}")

        refusal = _refused(lambda: ca.get_package_version_asset(
            packageVersion=_PINNED, asset=_ASSET, packageVersionRevision=foreign, **coords))
        assert refusal == _not_latest(foreign, mine), (
            f"in {target} a read pinned to the sibling's revision gave {refusal!r}")

    sibling = ca.get_package_version_asset(
        packageVersion=_SIBLING, asset=_ASSET, packageVersionRevision=foreign, **coords)
    sibling_body = sibling["asset"].read()
    assert sibling_body == _BYTES[_SIBLING], (
        f"the sibling's own pinned read served {len(sibling_body)} bytes that differ from its asset")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
