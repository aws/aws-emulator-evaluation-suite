"""copy-onto-a-differing-destination-version-rejected-until-overwrite-is-allowed."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-onto-a-differing-destination-version-rejected-until-overwrite-is-allowed"
GROUP = "copy-rejected"
SERVICES = ["codeartifact"]

_NAMESPACE = "artifacts"
_ASSET = "payload.dat"


def _cleanup_of(undo, *not_found):
    """Run ``undo``; a code in ``not_found`` means already gone, any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _drop_domain(ca, domain, budget_s=120.0):
    """Delete the domain once its repository count has caught up with the repository deletes."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    attempt = 0
    while True:
        attempt += 1
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt >= 10 or time.monotonic() >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _publish(ca, domain, repo, package, version, body):
    """Publish one generic asset and return the PublishPackageVersion response."""
    return ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=package,
        packageVersion=version, assetContent=body, assetName=_ASSET,
        assetSHA256=hashlib.sha256(body).hexdigest())


def _asset_bytes(ca, domain, repo, package, version):
    return ca.get_package_version_asset(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=package,
        packageVersion=version, asset=_ASSET)["asset"].read()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Copying a version whose destination copy holds other content fails ALREADY_EXISTS and leaves
    that content, allowOverwrite replaces it, and a repeat onto the identical version succeeds.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/copy-package.html
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-cpovw-").lower()
    source = ctx.unique_name("sim2real-cpovw-src-")
    target = ctx.unique_name("sim2real-cpovw-dst-")
    package = ctx.unique_name("cpovw-pkg-").lower()
    version, twin = "3.1.0", "3.2.0"
    wanted = f"{package} {version} built from the source repository\n".encode()
    stale = f"{package} {version} published straight to the destination\n".encode()

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    for repo in (source, target):
        ca.create_repository(domain=domain, repository=repo,
                             tags=[{"key": "sim2real", "value": CHECK}])
        ctx.on_cleanup(_cleanup_of(
            lambda r=repo: ca.delete_repository(domain=domain, repository=r),
            "ResourceNotFoundException"))

    from_source = _publish(ca, domain, source, package, version, wanted)
    _publish(ca, domain, source, package, twin, wanted)
    in_target = _publish(ca, domain, target, package, version, stale)
    assert from_source["versionRevision"] != in_target["versionRevision"], (
        "two versions with different assets were given the same revision "
        f"{from_source['versionRevision']!r}"
    )

    coords = dict(domain=domain, sourceRepository=source, destinationRepository=target,
                  format="generic", namespace=_NAMESPACE, package=package)
    refused = ca.copy_package_versions(versions=[version], **coords)
    want = {version: {"errorCode": "ALREADY_EXISTS",
                      "errorMessage": f"Version {version} already exists"}}
    assert refused["successfulVersions"] == {}, (
        f"the copy onto a differing version reported {refused['successfulVersions']!r} as copied"
    )
    assert refused["failedVersions"] == want, (
        f"failedVersions was {refused['failedVersions']!r}, expected {want!r}"
    )
    kept = _asset_bytes(ca, domain, target, package, version)
    assert kept == stale, (
        f"after the refused copy the destination asset holds {kept!r}, expected its own {stale!r}"
    )

    # The legal neighbour: a version absent from the destination copies in the same way.
    fresh = ca.copy_package_versions(versions=[twin], **coords)
    assert fresh["failedVersions"] == {} and set(fresh["successfulVersions"]) == {twin}, (
        f"copying the absent {twin} gave successful {sorted(fresh['successfulVersions'])!r}, "
        f"failed {fresh['failedVersions']!r}"
    )

    forced = ca.copy_package_versions(versions=[version], allowOverwrite=True, **coords)
    assert forced["failedVersions"] == {}, (
        f"the copy with allowOverwrite reported failures {forced['failedVersions']!r}"
    )
    assert set(forced["successfulVersions"]) == {version}, (
        f"the copy with allowOverwrite reported {sorted(forced['successfulVersions'])!r} copied"
    )
    replaced = _asset_bytes(ca, domain, target, package, version)
    assert replaced == wanted, (
        f"after the overwrite the destination asset holds {replaced!r}, expected {wanted!r}"
    )
    described = ca.describe_package_version(
        domain=domain, repository=target, format="generic", namespace=_NAMESPACE,
        package=package, packageVersion=version)["packageVersion"]
    assert described["revision"] == from_source["versionRevision"], (
        f"the overwritten version has revision {described['revision']!r}, expected the "
        f"source's {from_source['versionRevision']!r}"
    )

    again = ca.copy_package_versions(versions=[version], **coords)
    assert again["failedVersions"] == {}, (
        f"repeating the copy onto an identical version reported {again['failedVersions']!r}"
    )
    repeat = again["successfulVersions"].get(version, {}).get("revision")
    assert repeat == from_source["versionRevision"], (
        f"repeating the copy onto an identical version reported {again['successfulVersions']!r}, "
        f"expected {version} at revision {from_source['versionRevision']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
