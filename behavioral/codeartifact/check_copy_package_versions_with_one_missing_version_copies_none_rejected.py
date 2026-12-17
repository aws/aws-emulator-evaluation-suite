"""copy-package-versions-with-one-missing-version-copies-none-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'copy-package-versions-with-one-missing-version-copies-none-rejected'
GROUP = 'copy'
SERVICES = ['codeartifact']

NS = "promo"
PKG = "widget-bundle"
GONE = "ResourceNotFoundException"
REVISION = re.compile(r"\S{1,50}")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_domain(ca, domain: str) -> None:
    """Delete the domain, waiting out the Conflict it answers while its repositories finish deleting."""
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == GONE:
                return
            if code != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A copy naming one present and one absent version copies neither: the absent one fails
    NOT_FOUND, the present one SKIPPED, and the destination stays without the package until a
    copy of the present version alone succeeds and serves the same bytes and revision.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-cpmiss-")
    src = ctx.unique_name("sim2real-src-")
    dst = ctx.unique_name("sim2real-dst-")
    marker = [{"key": "sim2real", "value": CHECK}]
    scope = {"format": "generic", "namespace": NS, "package": PKG}

    ca.create_domain(domain=domain, tags=marker)
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    for repo in (src, dst):
        ca.create_repository(domain=domain, repository=repo, tags=marker)
        ctx.on_cleanup(_teardown(
            lambda r=repo: ca.delete_repository(domain=domain, repository=r), GONE))

    body = f"release notes for {CHECK}\n".encode()
    published = ca.publish_package_version(
        domain=domain, repository=src, packageVersion="1.4.0", assetContent=body,
        assetName="bundle.txt", assetSHA256=hashlib.sha256(body).hexdigest(), **scope)
    revision = published["versionRevision"]
    assert isinstance(revision, str) and REVISION.fullmatch(revision), (
        f"the publish returned revision {revision!r}, expected 1-50 non-space characters"
    )
    assert published["status"] == "Published", (
        f"the source version is {published['status']!r}, expected Published"
    )

    mixed = ca.copy_package_versions(
        domain=domain, sourceRepository=src, destinationRepository=dst,
        versions=["1.4.0", "8.8.8"], **scope)
    assert mixed["successfulVersions"] == {}, (
        f"a copy naming an absent version still copied {mixed['successfulVersions']!r}"
    )
    assert mixed["failedVersions"] == {
        "1.4.0": {"errorCode": "SKIPPED", "errorMessage": "Version 1.4.0 was skipped"},
        "8.8.8": {"errorCode": "NOT_FOUND", "errorMessage": "Could not find version 8.8.8"},
    }, f"failedVersions was {mixed['failedVersions']!r}"

    missing = (GONE, f"The generic package '{PKG}' with namespace '{NS}' does not exist in "
                     f"repository '{dst}'.")
    got = _refusal(lambda: ca.describe_package_version(
        domain=domain, repository=dst, packageVersion="1.4.0", **scope))
    assert got == missing, f"reading the skipped version in the destination gave {got!r}"

    single = ca.copy_package_versions(
        domain=domain, sourceRepository=src, destinationRepository=dst,
        versions=["1.4.0"], **scope)
    assert single["failedVersions"] == {}, (
        f"copying the present version alone failed: {single['failedVersions']!r}"
    )
    assert single["successfulVersions"] == {
        "1.4.0": {"revision": revision, "status": "Published"}
    }, f"successfulVersions was {single['successfulVersions']!r}"

    copied = ca.describe_package_version(
        domain=domain, repository=dst, packageVersion="1.4.0", **scope)["packageVersion"]
    assert (copied["revision"], copied["status"]) == (revision, "Published"), (
        f"the destination holds revision/status {(copied['revision'], copied['status'])!r}"
    )
    served = ca.get_package_version_asset(
        domain=domain, repository=dst, packageVersion="1.4.0", asset="bundle.txt", **scope)
    data = served["asset"].read()
    assert data == body, f"the destination served {data!r}, expected {body!r}"

    listed = ca.list_package_versions(domain=domain, repository=dst, **scope)["versions"]
    assert [v["version"] for v in listed] == ["1.4.0"], (
        f"the destination lists versions {[v['version'] for v in listed]!r}, expected only 1.4.0"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
