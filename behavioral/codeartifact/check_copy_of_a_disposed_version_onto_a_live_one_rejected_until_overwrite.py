"""copy-of-a-disposed-version-onto-a-live-one-rejected-until-overwrite."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-of-a-disposed-version-onto-a-live-one-rejected-until-overwrite"
GROUP = "copy-status-rejected"
SERVICES = ["codeartifact"]

SPACE = "retired"
PKG = "old-agent"
VER = "3.0.0"
REV = re.compile(r"\S{1,50}")


def _delete_settled(call, budget_s=120.0):
    """Issue a delete; a not-found answer is success, a Conflict is retried with growing pauses."""
    finish = time.monotonic() + budget_s
    nap = 1.0
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > finish:
                raise
            time.sleep(nap)
            nap = min(nap * 2, 8.0)


def _state(ca, domain, repo, coords):
    """(status, revision, origin repository) of VER in ``repo``."""
    pv = ca.describe_package_version(
        domain=domain, repository=repo, packageVersion=VER, **coords)["packageVersion"]
    return pv["status"], pv["revision"], pv["origin"]["domainEntryPoint"].get("repositoryName")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Disposed version copied onto a live destination version fails ALREADY_EXISTS and leaves it
    Published; with allowOverwrite the destination version takes the Disposed status and revision.
    """
    ca = ctx.client("codeartifact")
    mark = [{"key": "sim2real", "value": CHECK}]
    domain = ctx.unique_name("sim2real-disp-").lower()
    ca.create_domain(domain=domain, tags=mark)
    ctx.on_cleanup(lambda: _delete_settled(lambda: ca.delete_domain(domain=domain)))
    retired = ctx.unique_name("sim2real-disp-src-")
    ca.create_repository(domain=domain, repository=retired, tags=mark)
    ctx.on_cleanup(lambda: _delete_settled(
        lambda: ca.delete_repository(domain=domain, repository=retired)))
    live = ctx.unique_name("sim2real-disp-dst-")
    ca.create_repository(domain=domain, repository=live, tags=mark)
    ctx.on_cleanup(lambda: _delete_settled(
        lambda: ca.delete_repository(domain=domain, repository=live)))
    coords = {"format": "generic", "namespace": SPACE, "package": PKG}

    for repo, text in ((retired, b"build later withdrawn\n"), (live, b"build still in use\n")):
        ca.publish_package_version(
            domain=domain, repository=repo, packageVersion=VER, assetContent=text,
            assetName="agent.zip", assetSHA256=hashlib.sha256(text).hexdigest(), **coords)

    disposed = ca.dispose_package_versions(
        domain=domain, repository=retired, versions=[VER], **coords)
    assert disposed["failedVersions"] == {}, f"dispose failed: {disposed['failedVersions']!r}"
    gone_status, gone_rev, _ = _state(ca, domain, retired, coords)
    assert gone_status == "Disposed" and REV.fullmatch(gone_rev), (
        f"the source version reads {gone_status!r} with revision {gone_rev!r}"
    )
    before = _state(ca, domain, live, coords)
    assert before[0] == "Published" and before[1] != gone_rev and before[2] == live, (
        f"the destination version reads {before!r} before any copy"
    )

    refused = ca.copy_package_versions(
        domain=domain, sourceRepository=retired, destinationRepository=live,
        versions=[VER], **coords)
    assert refused["successfulVersions"] == {}, (
        f"the copy without allowOverwrite reported {refused['successfulVersions']!r} copied"
    )
    assert refused["failedVersions"] == {
        VER: {"errorCode": "ALREADY_EXISTS", "errorMessage": f"Version {VER} already exists"},
    }, f"failedVersions was {refused['failedVersions']!r}"
    kept = _state(ca, domain, live, coords)
    assert kept == before, f"the refused copy changed the destination from {before!r} to {kept!r}"

    forced = ca.copy_package_versions(
        domain=domain, sourceRepository=retired, destinationRepository=live,
        versions=[VER], allowOverwrite=True, **coords)
    assert forced["failedVersions"] == {}, (
        f"the overwriting copy reported failures {forced['failedVersions']!r}"
    )
    assert forced["successfulVersions"] == {VER: {"revision": gone_rev, "status": "Disposed"}}, (
        f"the overwriting copy reported {forced['successfulVersions']!r}"
    )
    after = _state(ca, domain, live, coords)
    assert after == ("Disposed", gone_rev, retired), (
        f"after the overwrite the destination version reads {after!r}, expected Disposed at the "
        f"source revision with the source as origin"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
