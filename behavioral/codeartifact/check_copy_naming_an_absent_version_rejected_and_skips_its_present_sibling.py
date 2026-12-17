"""copy-naming-an-absent-version-rejected-and-skips-its-present-sibling."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-naming-an-absent-version-rejected-and-skips-its-present-sibling"
GROUP = "copy-rejected"
SERVICES = ["codeartifact"]

_NAMESPACE = "promotion"
_ASSET = "bundle.txt"
_REVISION = re.compile(r"\S{1,50}")


def _gone_ok(undo, *not_found):
    """A cleanup that runs ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_domain(ca, domain, budget_s=120.0):
    """DeleteDomain, waiting out the ConflictException a just-deleted repository still causes."""
    stop = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(10):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() >= stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    ca.delete_domain(domain=domain)


def _refusal(fn):
    """(code, message) of a call that must fail; a success raises with what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


def _destination_versions(ca, coords, target, wanted, budget_s=60.0):
    """Versions the destination lists, polled until ``wanted`` appears or the budget runs out."""
    end = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(10):
        listed = ca.list_package_versions(
            domain=coords["domain"], repository=target, format=coords["format"],
            namespace=coords["namespace"], package=coords["package"])["versions"]
        names = sorted(v["version"] for v in listed)
        if wanted in names or time.monotonic() >= end:
            return names
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    return names


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A copy naming one present and one absent version copies neither: the absent one is NOT_FOUND,
    the present one SKIPPED, and the destination stays without the package until it is copied alone.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/copy-package.html
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-cpabs-").lower()
    source = ctx.unique_name("sim2real-cpabs-src-")
    target = ctx.unique_name("sim2real-cpabs-dst-")
    package = ctx.unique_name("cpabs-pkg-").lower()
    present, absent, older = "2.4.0", "2.5.0", "2.3.0"
    payload = f"release notes for {package} {present}\n".encode()

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _remove_domain(ca, domain))
    for repo in (source, target):
        ca.create_repository(domain=domain, repository=repo,
                             tags=[{"key": "sim2real", "value": CHECK}])
        ctx.on_cleanup(_gone_ok(lambda r=repo: ca.delete_repository(domain=domain, repository=r),
                                "ResourceNotFoundException"))

    published = ca.publish_package_version(
        domain=domain, repository=source, format="generic", namespace=_NAMESPACE,
        package=package, packageVersion=present, assetContent=payload, assetName=_ASSET,
        assetSHA256=hashlib.sha256(payload).hexdigest())
    assert published["status"] == "Published", (
        f"publishing {present} to the source left it {published['status']!r}, expected Published"
    )
    extra = f"release notes for {package} {older}\n".encode()
    other = ca.publish_package_version(
        domain=domain, repository=source, format="generic", namespace=_NAMESPACE,
        package=package, packageVersion=older, assetContent=extra, assetName=_ASSET,
        assetSHA256=hashlib.sha256(extra).hexdigest())
    for label, answer in ((present, published), (older, other)):
        revision = answer["versionRevision"]
        assert isinstance(revision, str) and _REVISION.fullmatch(revision), (
            f"publishing {label} returned revision {revision!r}, expected 1-50 non-space characters"
        )
    assert published["versionRevision"] != other["versionRevision"], (
        f"versions {present} and {older} were published with the same revision"
    )

    coords = dict(domain=domain, sourceRepository=source, destinationRepository=target,
                  format="generic", namespace=_NAMESPACE, package=package)
    mixed = ca.copy_package_versions(versions=[present, absent], **coords)
    assert mixed["successfulVersions"] == {}, (
        f"a copy naming an absent version still copied {mixed['successfulVersions']!r}"
    )
    want = {
        present: {"errorCode": "SKIPPED", "errorMessage": f"Version {present} was skipped"},
        absent: {"errorCode": "NOT_FOUND", "errorMessage": f"Could not find version {absent}"},
    }
    assert mixed["failedVersions"] == want, (
        f"failedVersions was {mixed['failedVersions']!r}, expected {want!r}"
    )

    # The skipped version must not have reached the destination by any other route.
    code, message = _refusal(lambda: ca.describe_package_version(
        domain=domain, repository=target, format="generic", namespace=_NAMESPACE,
        package=package, packageVersion=present))
    expected = ("ResourceNotFoundException",
                f"The generic package '{package}' with namespace '{_NAMESPACE}' does not exist "
                f"in repository '{target}'.")
    assert (code, message) == expected, (
        f"reading the skipped version in the destination gave {(code, message)!r}, "
        f"expected {expected!r}"
    )

    alone = ca.copy_package_versions(versions=[present], **coords)
    assert alone["failedVersions"] == {}, (
        f"copying {present} on its own reported failures {alone['failedVersions']!r}"
    )
    assert set(alone["successfulVersions"]) == {present}, (
        f"copying {present} on its own reported {sorted(alone['successfulVersions'])!r} as copied"
    )
    assert alone["successfulVersions"][present]["revision"] == published["versionRevision"], (
        f"the copy carries revision {alone['successfulVersions'][present]['revision']!r}, "
        f"expected the source's {published['versionRevision']!r}"
    )

    listed = _destination_versions(ca, coords, target, present)
    assert listed == [present], (
        f"the destination lists versions {listed!r}, expected only [{present!r}]"
    )
    fetched = ca.get_package_version_asset(
        domain=domain, repository=target, format="generic", namespace=_NAMESPACE,
        package=package, packageVersion=present, asset=_ASSET)["asset"].read()
    assert fetched == payload, (
        f"the copied asset holds {fetched!r}, expected the {len(payload)} bytes published"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
