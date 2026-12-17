"""copy-package-versions-with-a-revision-the-source-does-not-hold-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'copy-package-versions-with-a-revision-the-source-does-not-hold-rejected'
GROUP = 'copy'
SERVICES = ['codeartifact']

NS = "infra"
PKG = "bootstrap-scripts"
NOPE = "ResourceNotFoundException"
REVISION = re.compile(r"\S{1,50}")
MISMATCH = re.compile(r"current revision: (\S{1,50}), expected revision: (\S{1,50})")


def _safe(delete, *gone: str):
    """Run ``delete``; only the resource's not-found codes are taken as already deleted."""

    def run_it() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _delete_domain_when_empty(ca, domain: str) -> None:
    """Delete the domain, retrying the Conflict it gives while repository deletes complete."""
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == NOPE:
                return
            if code != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _code_and_message(fn):
    """(code, message) of the refusal ``fn`` earns; raises if it is accepted."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A versionRevisions copy pinning a revision the source version does not have fails
    MISMATCHED_REVISION and copies nothing; pinning the source's own revision copies it.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-cprev-")
    src = ctx.unique_name("sim2real-origin-")
    dst = ctx.unique_name("sim2real-target-")
    marker = [{"key": "sim2real", "value": CHECK}]
    scope = {"format": "generic", "namespace": NS, "package": PKG}

    ca.create_domain(domain=domain, tags=marker)
    ctx.on_cleanup(lambda: _delete_domain_when_empty(ca, domain))
    for repo in (src, dst):
        ca.create_repository(domain=domain, repository=repo, tags=marker)
        ctx.on_cleanup(_safe(
            lambda r=repo: ca.delete_repository(domain=domain, repository=r), NOPE))

    revs = {}
    for version, text in (("2.2.0", b"#!/bin/sh\necho two-two\n"),
                          ("2.3.0", b"#!/bin/sh\necho two-three\n")):
        revs[version] = ca.publish_package_version(
            domain=domain, repository=src, packageVersion=version, assetContent=text,
            assetName="setup.sh", assetSHA256=hashlib.sha256(text).hexdigest(),
            **scope)["versionRevision"]
        assert isinstance(revs[version], str) and REVISION.fullmatch(revs[version]), (
            f"publishing {version} returned revision {revs[version]!r}, expected 1-50 "
            f"non-space characters"
        )
    wrong = revs["2.3.0"]
    assert wrong != revs["2.2.0"], f"two builds share the revision {wrong!r}"

    pinned_wrong = ca.copy_package_versions(
        domain=domain, sourceRepository=src, destinationRepository=dst,
        versionRevisions={"2.2.0": wrong}, **scope)
    assert pinned_wrong["successfulVersions"] == {}, (
        f"a copy pinned to another version's revision copied "
        f"{pinned_wrong['successfulVersions']!r}"
    )
    failed = pinned_wrong["failedVersions"]
    assert list(failed) == ["2.2.0"], f"failedVersions was {failed!r}"
    assert failed["2.2.0"]["errorCode"] == "MISMATCHED_REVISION", (
        f"the pinned copy failed {failed['2.2.0']!r}, expected MISMATCHED_REVISION"
    )
    slots = MISMATCH.fullmatch(failed["2.2.0"]["errorMessage"])
    assert slots, f"the MISMATCHED_REVISION message was {failed['2.2.0']['errorMessage']!r}"
    assert slots.groups() == (revs["2.2.0"], wrong), (
        f"the message names current/expected revisions {slots.groups()!r}, expected the "
        f"source's own revision then the pinned one"
    )

    got = _code_and_message(lambda: ca.describe_package_version(
        domain=domain, repository=dst, packageVersion="2.2.0", **scope))
    assert got == (NOPE, f"The generic package '{PKG}' with namespace '{NS}' does not exist "
                         f"in repository '{dst}'."), (
        f"after the refused copy the destination read gave {got!r}"
    )

    pinned_right = ca.copy_package_versions(
        domain=domain, sourceRepository=src, destinationRepository=dst,
        versionRevisions={"2.2.0": revs["2.2.0"]}, **scope)
    assert pinned_right["failedVersions"] == {}, (
        f"pinning the source's own revision failed: {pinned_right['failedVersions']!r}"
    )
    assert pinned_right["successfulVersions"] == {
        "2.2.0": {"revision": revs["2.2.0"], "status": "Published"}
    }, f"successfulVersions was {pinned_right['successfulVersions']!r}"

    listed = {v["version"]: v["revision"] for v in ca.list_package_versions(
        domain=domain, repository=dst, **scope)["versions"]}
    assert listed == {"2.2.0": revs["2.2.0"]}, (
        f"the destination lists {listed!r}, expected only 2.2.0 at its source revision"
    )
    data = ca.get_package_version_asset(
        domain=domain, repository=dst, packageVersion="2.2.0", asset="setup.sh",
        **scope)["asset"].read()
    assert data == b"#!/bin/sh\necho two-two\n", f"the copied asset is {data!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
