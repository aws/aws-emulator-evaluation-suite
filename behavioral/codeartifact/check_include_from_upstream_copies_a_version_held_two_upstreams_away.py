"""include-from-upstream-copies-a-version-held-two-upstreams-away."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "include-from-upstream-copies-a-version-held-two-upstreams-away"
GROUP = "copy-upstreams"
SERVICES = ["codeartifact"]

SCOPE = "relay"
PKG = "far-artifact"
VERSION = "9.2.0"
BODY = b"built only in the farthest repository\n"
REVISION = re.compile(r"\S{1,50}")


def _gone_ok(fn, budget_s=120.0):
    """Run a CodeArtifact delete; not-found means done, a Conflict is waited out with backoff."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)


def _refusal(fn):
    """(code, message) of a call expected to fail; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """With includeFromUpstream, a copy reaches a version two upstream hops above the source when the
    source holds no version of that package, and keeps its revision, origin and bytes.
    """
    ca = ctx.client("codeartifact")
    label = [{"key": "sim2real", "value": CHECK}]
    domain = ctx.unique_name("sim2real-far-").lower()
    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(lambda: _gone_ok(lambda: ca.delete_domain(domain=domain)))

    def make_repo(prefix, upstream=None):
        name = ctx.unique_name(prefix)
        extra = {"upstreams": [{"repositoryName": upstream}]} if upstream else {}
        ca.create_repository(domain=domain, repository=name, tags=label, **extra)
        ctx.on_cleanup(lambda n=name: _gone_ok(
            lambda: ca.delete_repository(domain=domain, repository=n)))
        return name

    far = make_repo("sim2real-far-top-")
    middle = make_repo("sim2real-far-mid-", far)
    near = make_repo("sim2real-far-src-", middle)
    target = make_repo("sim2real-far-dst-")
    coords = {"format": "generic", "namespace": SCOPE, "package": PKG}

    published = ca.publish_package_version(
        domain=domain, repository=far, packageVersion=VERSION, assetContent=BODY,
        assetName="far.bin", assetSHA256=hashlib.sha256(BODY).hexdigest(), **coords)
    far_rev = published["versionRevision"]
    assert isinstance(far_rev, str) and REVISION.fullmatch(far_rev), (
        f"the publish returned revision {far_rev!r}"
    )

    plain = _refusal(lambda: ca.copy_package_versions(
        domain=domain, sourceRepository=near, destinationRepository=target,
        versions=[VERSION], **coords))
    assert plain == ("ResourceNotFoundException",
                     f"The generic package '{PKG}' with namespace '{SCOPE}' does not exist in "
                     f"repository '{near}'."), (
        f"a copy without includeFromUpstream answered {plain!r}"
    )

    copied = ca.copy_package_versions(
        domain=domain, sourceRepository=near, destinationRepository=target,
        versions=[VERSION], includeFromUpstream=True, **coords)
    assert copied["failedVersions"] == {}, (
        f"the upstream copy reported failures {copied['failedVersions']!r}"
    )
    assert copied["successfulVersions"] == {VERSION: {"revision": far_rev, "status": "Published"}}, (
        f"the upstream copy reported {copied['successfulVersions']!r}, expected {VERSION} at the "
        f"farthest repository's revision, Published"
    )

    landed = ca.describe_package_version(
        domain=domain, repository=target, packageVersion=VERSION, **coords)["packageVersion"]
    assert (landed["revision"], landed["status"]) == (far_rev, "Published"), (
        f"the destination describes {VERSION} as {landed['revision']!r}/{landed['status']!r}"
    )
    origin = landed["origin"]
    assert (origin["domainEntryPoint"].get("repositoryName"), origin["originType"]) == (
        far, "INTERNAL"), f"the copied version names its origin as {origin!r}"

    served = ca.get_package_version_asset(
        domain=domain, repository=target, packageVersion=VERSION, asset="far.bin",
        **coords)["asset"].read()
    assert served == BODY, f"the destination serves {served!r}, expected {BODY!r}"

    near_view = _refusal(lambda: ca.list_package_versions(
        domain=domain, repository=near, **coords))
    assert near_view == ("ResourceNotFoundException",
                         f"The generic package '{PKG}' with namespace '{SCOPE}' does not exist in "
                         f"repository '{near}'."), (
        f"after the copy the source repository answers {near_view!r} for the package"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
