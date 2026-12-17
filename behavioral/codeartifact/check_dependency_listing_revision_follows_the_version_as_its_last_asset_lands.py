"""dependency-listing-revision-follows-the-version-as-its-last-asset-lands."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dependency-listing-revision-follows-the-version-as-its-last-asset-lands"
GROUP = "package-version-revision"
SERVICES = ["codeartifact"]

_NS = "datasets"
_PKG = "weather-grid"
_VER = "0.9.0"


def _gone(undo, missing: str):
    """Cleanup that runs ``undo`` and treats only ``missing`` as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _drop_domain(ca, name: str) -> None:
    """DeleteDomain, waiting out the conflict while a just-deleted repository still counts."""
    for attempt in range(10):
        try:
            ca.delete_domain(domain=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _put(ca, domain, repo, name, body, *, more: bool) -> dict:
    return ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=_PKG,
        packageVersion=_VER, assetContent=body, assetName=name,
        assetSHA256=hashlib.sha256(body).hexdigest(), unfinished=more,
    )


def _views(ca, domain, repo):
    """(dependency listing, described version) for the one version under test."""
    coords = dict(domain=domain, repository=repo, format="generic", namespace=_NS,
                  package=_PKG, packageVersion=_VER)
    deps = ca.list_package_version_dependencies(**coords)
    desc = ca.describe_package_version(**coords)["packageVersion"]
    return deps, desc


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListPackageVersionDependencies reports the version's current versionRevision: it matches
    DescribePackageVersion while the version is unfinished and moves with it when the last asset lands.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/APIReference/API_ListPackageVersionDependencies.html
    """
    ca = ctx.client("codeartifact")
    tag = [{"key": "sim2real", "value": CHECK}]
    domain = ctx.unique_name("sim2real-deprev-").lower()
    repo = ctx.unique_name("sim2real-deprev-repo-")

    ca.create_domain(domain=domain, tags=tag)
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    ca.create_repository(domain=domain, repository=repo, tags=tag)
    ctx.on_cleanup(_gone(lambda: ca.delete_repository(domain=domain, repository=repo),
                         "ResourceNotFoundException"))

    opened = _put(ca, domain, repo, "grid-part-1.csv", b"lat,lon,temp\n47.6,-122.3,11\n", more=True)
    early = opened["versionRevision"]
    assert isinstance(early, str) and 1 <= len(early) <= 50, f"first publish revision is {early!r}"
    deps, desc = _views(ca, domain, repo)
    assert desc["status"] == "Unfinished", f"after a first unfinished asset status is {desc['status']!r}"
    assert deps["versionRevision"] == early == desc["revision"], (
        f"unfinished version: listing revision {deps['versionRevision']!r}, publish revision "
        f"{early!r}, described revision {desc['revision']!r}; all three must agree"
    )
    assert deps["dependencies"] == [], f"a generic version listed dependencies {deps['dependencies']!r}"
    coords = (deps["format"], deps["namespace"], deps["package"], deps["version"])
    assert coords == ("generic", _NS, _PKG, _VER), f"the listing names the version as {coords!r}"

    closed = _put(ca, domain, repo, "grid-part-2.csv", b"lat,lon,temp\n45.5,-122.7,9\n", more=False)
    late = closed["versionRevision"]
    assert isinstance(late, str) and 1 <= len(late) <= 50, f"final publish revision is {late!r}"
    assert late != early, f"adding an asset kept the revision {early!r}; a new asset set needs a new one"

    deps, desc = _views(ca, domain, repo)
    assert desc["status"] == "Published", f"after the final asset status is {desc['status']!r}"
    assert deps["versionRevision"] == late == desc["revision"], (
        f"published version: listing revision {deps['versionRevision']!r}, publish revision "
        f"{late!r}, described revision {desc['revision']!r}; the listing must follow the version"
    )
    assert deps["dependencies"] == [], f"after publishing, dependencies were {deps['dependencies']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
