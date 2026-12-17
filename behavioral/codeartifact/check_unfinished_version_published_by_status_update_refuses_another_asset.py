"""unfinished-version-published-by-status-update-refuses-another-asset."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unfinished-version-published-by-status-update-refuses-another-asset"
GROUP = "package-version-status"
SERVICES = ["codeartifact"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _publish(ca, coords, version, name, body, **extra):
    return ca.publish_package_version(
        packageVersion=version, assetContent=body, assetName=name,
        assetSHA256=hashlib.sha256(body).hexdigest(), **coords, **extra)


def _asset_names(ca, coords, version) -> set:
    names = set()
    token = None
    while True:
        extra = {"nextToken": token} if token else {}
        page = ca.list_package_version_assets(packageVersion=version, **coords, **extra)
        names.update(a["name"] for a in page["assets"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A version built only from unfinished publishes becomes Published through
    UpdatePackageVersionsStatus, and a later asset for it is refused with ConflictException.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/publishing-using-generic-packages.html
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-us-").lower()
    repository = ctx.unique_name("sim2real-us-repo-")
    package = ctx.unique_name("closer-")
    coords = dict(domain=domain, repository=repository, format="generic",
                  namespace="sim2real", package=package)

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain),
                             "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=repository,
                         tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ca.delete_repository(domain=domain, repository=repository),
        "ResourceNotFoundException"))

    parts = {"part-1.dat": b"one\n", "part-2.dat": b"two\n"}
    for name, body in parts.items():
        out = _publish(ca, coords, "3.0.0", name, body, unfinished=True)
        assert out["status"] == "Unfinished", (
            f"an unfinished publish of {name!r} left the version {out['status']!r}"
        )

    revision = ca.describe_package_version(packageVersion="3.0.0", **coords)["packageVersion"][
        "revision"]
    assert isinstance(revision, str) and re.fullmatch(r"\S{1,50}", revision), (
        f"DescribePackageVersion returned revision {revision!r}; expected 1-50 non-space characters"
    )
    closed = ca.update_package_versions_status(
        versions=["3.0.0"], expectedStatus="Unfinished", targetStatus="Published", **coords)
    assert closed.get("failedVersions") == {}, (
        f"closing the version reported failures {closed.get('failedVersions')!r}"
    )
    assert closed["successfulVersions"].get("3.0.0", {}).get("status") == "Published", (
        f"closing the version reported {closed['successfulVersions']!r}"
    )
    after = ca.describe_package_version(packageVersion="3.0.0", **coords)["packageVersion"]
    assert after["status"] == "Published", (
        f"DescribePackageVersion reports {after['status']!r} after the status update"
    )
    assert after["revision"] == revision, (
        f"the status update changed the revision from {revision!r} to {after['revision']!r}; it "
        f"adds no asset"
    )

    late = b"three\n"
    got = _refusal(lambda: _publish(ca, coords, "3.0.0", "part-3.dat", late, unfinished=True))
    expected = (
        "ConflictException",
        f"Cannot update existing generic package version 'sim2real/{package}/3.0.0' with "
        f"status 'Published'. Only 'Unfinished' package versions can be updated.",
    )
    assert got == expected, f"a late asset for the Published version gave {got!r}, expected {expected!r}"

    held = _asset_names(ca, coords, "3.0.0")
    assert held == set(parts), (
        f"the Published version holds {sorted(held)!r} after the refused asset, expected "
        f"{sorted(parts)!r}"
    )
    for name, body in parts.items():
        served = ca.get_package_version_asset(
            packageVersion="3.0.0", asset=name, **coords)["asset"].read()
        assert served == body, f"asset {name!r} serves {served!r}, published as {body!r}"

    # The same asset is accepted into a version that is still open.
    control = _publish(ca, coords, "3.0.1", "part-3.dat", late)
    assert control["status"] == "Published", (
        f"the same asset in a new version left it {control['status']!r}, expected 'Published'"
    )
    assert _asset_names(ca, coords, "3.0.1") == {"part-3.dat"}, (
        "the new version does not list the asset it was published with"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
