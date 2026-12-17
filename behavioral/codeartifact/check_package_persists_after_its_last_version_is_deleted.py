"""package-persists-after-its-last-version-is-deleted."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "package-persists-after-its-last-version-is-deleted"
GROUP = "package-lifecycle"
SERVICES = ["codeartifact"]

_NAMESPACE = "lastver"
_PACKAGE = "solo"
_VERSION = "1.0.0"
_ASSET = "solo.bin"
_BYTES = b"only version of a package that outlives it\n"


def _undo_on_cleanup(undo, *absent_codes: str):
    """Run ``undo`` at cleanup; any refusal but the named absent codes propagates."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _drop_domain(ca, domain: str) -> None:
    """DeleteDomain, retried with backoff while repository deletes are still settling."""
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _version_names(ca, domain: str, repo: str) -> list[str]:
    pages = ca.get_paginator("list_package_versions").paginate(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_PACKAGE
    )
    return sorted(v["version"] for page in pages for v in page["versions"])


def _listed_packages(ca, domain: str, repo: str) -> list[tuple]:
    pages = ca.get_paginator("list_packages").paginate(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE,
        packagePrefix=_PACKAGE,
    )
    return sorted(
        (p.get("namespace"), p["package"]) for page in pages for p in page["packages"]
        if p["package"] == _PACKAGE
    )


def _poll(read, want, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {got!r} after {budget_s}s, expected {want!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Deleting a package's only version leaves the package itself: it still describes and lists
    with no versions and its old asset is not found, until DeletePackage removes it.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/delete-package.html
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-lv-").lower()
    repo = ctx.unique_name("sim2real-lastver-repo-")
    label = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    ca.create_repository(domain=domain, repository=repo, tags=label)
    ctx.on_cleanup(_undo_on_cleanup(
        lambda: ca.delete_repository(domain=domain, repository=repo), "ResourceNotFoundException"))

    published = ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_PACKAGE,
        packageVersion=_VERSION, assetName=_ASSET, assetContent=_BYTES,
        assetSHA256=hashlib.sha256(_BYTES).hexdigest(),
    )
    assert published["status"] == "Published", f"publish left status {published['status']!r}"
    _poll(lambda: _version_names(ca, domain, repo), [_VERSION], "versions after publish")

    removed = ca.delete_package_versions(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_PACKAGE,
        versions=[_VERSION],
    )
    assert removed["failedVersions"] == {}, f"delete reported failures {removed['failedVersions']!r}"
    assert removed["successfulVersions"][_VERSION]["status"] == "Deleted", (
        f"delete reported {removed['successfulVersions']!r}, expected {_VERSION} Deleted"
    )
    _poll(lambda: _version_names(ca, domain, repo), [], "versions after deleting the last one")

    package = ca.describe_package(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_PACKAGE
    )["package"]
    seen = (package["format"], package.get("namespace"), package["name"])
    assert seen == ("generic", _NAMESPACE, _PACKAGE), (
        f"the versionless package described as {seen!r}"
    )
    listed = _listed_packages(ca, domain, repo)
    assert listed == [(_NAMESPACE, _PACKAGE)], f"ListPackages showed {listed!r} for the package"

    version = _refusal(lambda: ca.describe_package_version(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_PACKAGE,
        packageVersion=_VERSION,
    ))
    assert version == ("ResourceNotFoundException", (
        f"The generic package '{_PACKAGE}' with namespace '{_NAMESPACE}' "
        f"does not exist in repository '{repo}'."
    )), f"describing the deleted version gave {version!r}"

    asset = _refusal(lambda: ca.get_package_version_asset(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_PACKAGE,
        packageVersion=_VERSION, asset=_ASSET,
    ))
    coordinate = (
        f"PackageVersionCoordinateEntity{{name={_PACKAGE}, type=GENERIC, namespace={_NAMESPACE}, "
        f"version={_VERSION}, displayName={_NAMESPACE}/{_PACKAGE}/{_VERSION}}}"
    )
    asset_message = re.fullmatch(
        r"Package version not found in repo\. repoId = '[0-9a-f-]{36}', packageCoordinate = '"
        + re.escape(coordinate) + r"'\.",
        asset[1],
    )
    assert asset[0] == "ResourceNotFoundException" and asset_message, (
        f"reading the deleted version's asset gave code {asset[0]!r}, message {asset[1]!r}"
    )

    gone = ca.delete_package(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_PACKAGE
    )["deletedPackage"]
    assert gone["package"] == _PACKAGE, f"DeletePackage reported {gone!r}"
    _poll(lambda: _listed_packages(ca, domain, repo), [], "ListPackages after DeletePackage")
    after = _refusal(lambda: ca.describe_package(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_PACKAGE
    ))
    assert after == (
        "ResourceNotFoundException",
        f"Package not found in repository. Package = {{format=generic, name={_PACKAGE}}}",
    ), f"describing the deleted package gave {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
