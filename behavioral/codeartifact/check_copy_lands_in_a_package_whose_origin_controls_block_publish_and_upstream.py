"""copy-lands-in-a-package-whose-origin-controls-block-publish-and-upstream."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-lands-in-a-package-whose-origin-controls-block-publish-and-upstream"
GROUP = "copy-origin-controls"
SERVICES = ["codeartifact"]

SPACE = "gated"
PKG = "locked-cli"
BLOCKED = {"publish": "BLOCK", "upstream": "BLOCK"}


def _drop(call, budget_s=120.0):
    """Delete, retrying a Conflict with backoff; not-found counts as deleted."""
    limit = time.monotonic() + budget_s
    step = 1.0
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > limit:
                raise
            time.sleep(step)
            step = min(step * 2, 8.0)


def _refused(call):
    """(code, message) of a call that must fail; an accepted call raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _restrictions(ca, domain, repo, coords, want, budget_s=60.0):
    """The package's origin restrictions, polled until they read ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        pkg = ca.describe_package(domain=domain, repository=repo, **coords)["package"]
        got = pkg.get("originConfiguration", {}).get("restrictions")
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the origin restrictions read {got!r}, never {want!r}")
        time.sleep(2)


def _blob(text):
    return {"assetContent": text, "assetSHA256": hashlib.sha256(text).hexdigest()}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Origin controls that block direct publish and upstream retention for a package do not stop
    CopyPackageVersions: the copy lands while a direct publish to that package is refused.
    """
    ca = ctx.client("codeartifact")
    stamp = [{"key": "sim2real", "value": CHECK}]
    domain = ctx.unique_name("sim2real-gate-").lower()
    ca.create_domain(domain=domain, tags=stamp)
    ctx.on_cleanup(lambda: _drop(lambda: ca.delete_domain(domain=domain)))
    supplier = ctx.unique_name("sim2real-gate-src-")
    ca.create_repository(domain=domain, repository=supplier, tags=stamp)
    ctx.on_cleanup(lambda: _drop(lambda: ca.delete_repository(domain=domain, repository=supplier)))
    guarded = ctx.unique_name("sim2real-gate-dst-")
    ca.create_repository(domain=domain, repository=guarded, tags=stamp)
    ctx.on_cleanup(lambda: _drop(lambda: ca.delete_repository(domain=domain, repository=guarded)))
    coords = {"format": "generic", "namespace": SPACE, "package": PKG}

    shipped = b"released cli build\n"
    made = ca.publish_package_version(
        domain=domain, repository=supplier, packageVersion="4.0.0", assetName="cli.bin",
        **_blob(shipped), **coords)
    rev = made["versionRevision"]
    assert isinstance(rev, str) and rev.strip() == rev and 0 < len(rev) <= 50, (
        f"the source publish returned revision {rev!r}"
    )

    put = ca.put_package_origin_configuration(
        domain=domain, repository=guarded, restrictions=BLOCKED, **coords)
    assert put["originConfiguration"]["restrictions"] == BLOCKED, (
        f"PutPackageOriginConfiguration answered {put['originConfiguration']!r}"
    )
    _restrictions(ca, domain, guarded, coords, BLOCKED)

    open_coords = {**coords, "package": PKG + "-open"}
    control = ca.publish_package_version(
        domain=domain, repository=guarded, packageVersion="0.9.0", assetName="cli.bin",
        **_blob(b"pushed straight in\n"), **open_coords)
    assert control["status"] == "Published", (
        f"the same publish to an unrestricted package in that repository left {control['status']!r}"
    )

    direct = _refused(lambda: ca.publish_package_version(
        domain=domain, repository=guarded, packageVersion="0.9.0", assetName="cli.bin",
        **_blob(b"pushed straight in\n"), **coords))
    assert direct == ("ValidationException",
                      "This package is configured to block new versions from being published."), (
        f"a direct publish to the blocked package answered {direct!r}"
    )

    copied = ca.copy_package_versions(
        domain=domain, sourceRepository=supplier, destinationRepository=guarded,
        versions=["4.0.0"], **coords)
    assert copied["failedVersions"] == {}, (
        f"the copy into the blocked package failed: {copied['failedVersions']!r}"
    )
    assert copied["successfulVersions"] == {"4.0.0": {"revision": rev, "status": "Published"}}, (
        f"the copy into the blocked package reported {copied['successfulVersions']!r}"
    )

    listed = {}
    for page in ca.get_paginator("list_package_versions").paginate(
            domain=domain, repository=guarded, **coords):
        listed.update({v["version"]: (v["revision"], v["origin"]["originType"]) for v in page["versions"]})
    assert listed == {"4.0.0": (rev, "INTERNAL")}, (
        f"the blocked package lists {listed!r}, expected only the copied 4.0.0"
    )
    body = ca.get_package_version_asset(
        domain=domain, repository=guarded, packageVersion="4.0.0", asset="cli.bin",
        **coords)["asset"].read()
    assert body == shipped, f"the copied version serves {body!r}"
    still = ca.describe_package(
        domain=domain, repository=guarded, **coords)["package"]["originConfiguration"]["restrictions"]
    assert still == BLOCKED, f"after the copy the package's restrictions read {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
