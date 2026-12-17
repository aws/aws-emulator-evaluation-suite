"""copy-of-a-version-deleted-from-the-source-rejected-as-not-found."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-of-a-version-deleted-from-the-source-rejected-as-not-found"
GROUP = "version-copy"
SERVICES = ["codeartifact"]

_ORG = "handoff"
_FILE = "output.bin"
# PackageVersionRevision: 1 to 50 non-whitespace characters.
_REVISION = re.compile(r"\S{1,50}")


def _unless_gone(action, *gone_codes):
    """Teardown for ``action``; it tolerates only the given not-found codes and raises the rest."""

    def teardown() -> None:
        try:
            action()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return teardown


def _domain_down(ca, name) -> None:
    """DeleteDomain, retried with backoff while it answers ConflictException, eight tries at most."""
    wait = 1.0
    for attempt in range(8):
        try:
            ca.delete_domain(domain=name)
            return
        except ClientError as err:
            if err.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 10.0)


def _refused(call):
    """(code, message) for a refused call; an accepted one raises with what it returned."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A version deleted from the source can no longer be copied: the copy reports it NOT_FOUND and
    the destination stays without it, while a version still present copies with its revision.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-cpnf-").lower()
    source = ctx.unique_name("sim2real-cpnf-src-")
    target = ctx.unique_name("sim2real-cpnf-dst-")
    package = ctx.unique_name("pkg-")
    label = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(_unless_gone(lambda: _domain_down(ca, domain), "ResourceNotFoundException"))
    for repo in (source, target):
        ca.create_repository(domain=domain, repository=repo, tags=label)
        ctx.on_cleanup(_unless_gone(lambda r=repo: ca.delete_repository(domain=domain, repository=r),
                                    "ResourceNotFoundException"))

    scope = {"format": "generic", "namespace": _ORG, "package": package}
    in_source = {"domain": domain, "repository": source, **scope}
    in_target = {"domain": domain, "repository": target, **scope}
    copy_args = {"domain": domain, "sourceRepository": source, "destinationRepository": target,
                 **scope}
    revisions = {}
    contents = {}
    for version in ("0.9.0", "1.0.0"):
        contents[version] = f"artifact {version}".encode()
        out = ca.publish_package_version(
            **in_source, packageVersion=version, assetName=_FILE, assetContent=contents[version],
            assetSHA256=hashlib.sha256(contents[version]).hexdigest(),
        )
        revisions[version] = out["versionRevision"]
        assert isinstance(revisions[version], str) and _REVISION.fullmatch(revisions[version]), (
            f"publishing {version} returned revision {revisions[version]!r}, not 1-50 non-space chars"
        )
    assert revisions["0.9.0"] != revisions["1.0.0"], (
        f"two publishes returned the same revision {revisions['0.9.0']!r}"
    )

    removed = ca.delete_package_versions(**in_source, versions=["0.9.0"])
    assert removed["successfulVersions"]["0.9.0"]["status"] == "Deleted", (
        f"deleting 0.9.0 from the source answered {removed!r}"
    )
    gone = _refused(lambda: ca.describe_package_version(**in_source, packageVersion="0.9.0"))
    assert gone == (
        "ResourceNotFoundException",
        f"The generic package '{package}' with namespace '{_ORG}' "
        f"does not exist in repository '{source}'.",
    ), f"describing the deleted 0.9.0 in the source answered {gone!r}"
    pages = ca.get_paginator("list_package_versions").paginate(**in_source)
    still = sorted(v["version"] for page in pages for v in page["versions"])
    assert still == ["1.0.0"], f"after the delete the source lists {still!r}, expected only 1.0.0"

    attempt = ca.copy_package_versions(**copy_args, versions=["0.9.0"])
    assert attempt["successfulVersions"] == {}, (
        f"copying the deleted version reported successes {attempt['successfulVersions']!r}"
    )
    want = {"0.9.0": {"errorCode": "NOT_FOUND", "errorMessage": "Could not find version 0.9.0"}}
    assert attempt["failedVersions"] == want, (
        f"failedVersions was {attempt['failedVersions']!r}, expected {want!r}"
    )
    absent = _refused(lambda: ca.describe_package(**in_target))
    assert absent == (
        "ResourceNotFoundException",
        f"Package not found in repository. Package = {{format=generic, name={package}}}",
    ), f"the destination package after the refused copy reads {absent!r}"

    control = ca.copy_package_versions(**copy_args, versions=["1.0.0"])
    assert control["failedVersions"] == {}, (
        f"copying the present version reported failures {control['failedVersions']!r}"
    )
    assert control["successfulVersions"] == {
        "1.0.0": {"revision": revisions["1.0.0"], "status": "Published"}
    }, f"copying the present version reported {control['successfulVersions']!r}"
    pages = ca.get_paginator("list_package_versions").paginate(**in_target)
    listed = sorted(v["version"] for page in pages for v in page["versions"])
    assert listed == ["1.0.0"], f"the destination lists {listed!r}, expected only 1.0.0"
    served = ca.get_package_version_asset(**in_target, packageVersion="1.0.0", asset=_FILE)
    body = served["asset"].read()
    assert body == contents["1.0.0"], f"the destination serves {body!r}, expected {contents['1.0.0']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
