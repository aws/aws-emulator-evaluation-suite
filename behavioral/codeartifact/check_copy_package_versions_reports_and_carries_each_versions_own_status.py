"""copy-package-versions-reports-and-carries-each-versions-own-status."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-package-versions-reports-and-carries-each-versions-own-status"
GROUP = "version-copy"
SERVICES = ["codeartifact"]

_ORG = "promote"
_FILE = "bundle.dat"
# PackageVersionRevision: 1 to 50 non-whitespace characters.
_REVISION = re.compile(r"\S{1,50}")


def _guarded(action, *gone_codes):
    """Cleanup wrapper: a not-found code listed here means already deleted; other errors raise."""

    def teardown() -> None:
        try:
            action()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return teardown


def _drop_domain(ca, name) -> None:
    """DeleteDomain with a bounded backoff on the ConflictException of a repository still going."""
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyPackageVersions reports each copied version with its source revision and status, and an
    Unlisted version lands Unlisted beside a Published one, with the same bytes in both places.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-cpst-").lower()
    source = ctx.unique_name("sim2real-cpst-src-")
    target = ctx.unique_name("sim2real-cpst-dst-")
    package = ctx.unique_name("lib-")
    label = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(_guarded(lambda: _drop_domain(ca, domain), "ResourceNotFoundException"))
    for repo in (source, target):
        ca.create_repository(domain=domain, repository=repo, tags=label)
        ctx.on_cleanup(_guarded(lambda r=repo: ca.delete_repository(domain=domain, repository=r),
                                "ResourceNotFoundException"))

    scope = {"format": "generic", "namespace": _ORG, "package": package}
    in_source = {"domain": domain, "repository": source, **scope}
    in_target = {"domain": domain, "repository": target, **scope}
    revisions = {}
    contents = {}
    for version in ("3.0.0", "3.1.0"):
        contents[version] = f"build output {version}".encode()
        out = ca.publish_package_version(
            **in_source, packageVersion=version, assetName=_FILE, assetContent=contents[version],
            assetSHA256=hashlib.sha256(contents[version]).hexdigest(),
        )
        revisions[version] = out["versionRevision"]
        assert isinstance(revisions[version], str) and _REVISION.fullmatch(revisions[version]), (
            f"publishing {version} returned revision {revisions[version]!r}, not 1-50 non-space chars"
        )
    assert revisions["3.0.0"] != revisions["3.1.0"], (
        f"two publishes returned the same revision {revisions['3.0.0']!r}"
    )

    flipped = ca.update_package_versions_status(**in_source, versions=["3.1.0"],
                                                targetStatus="Unlisted")
    assert flipped["successfulVersions"]["3.1.0"]["status"] == "Unlisted", (
        f"unlisting 3.1.0 in the source answered {flipped!r}"
    )

    copied = ca.copy_package_versions(
        domain=domain, sourceRepository=source, destinationRepository=target,
        versions=["3.0.0", "3.1.0"], **scope,
    )
    assert copied["failedVersions"] == {}, f"the copy reported failures {copied['failedVersions']!r}"
    expected = {
        "3.0.0": {"revision": revisions["3.0.0"], "status": "Published"},
        "3.1.0": {"revision": revisions["3.1.0"], "status": "Unlisted"},
    }
    assert copied["successfulVersions"] == expected, (
        f"successfulVersions was {copied['successfulVersions']!r}, expected {expected!r}"
    )

    for version, status in (("3.0.0", "Published"), ("3.1.0", "Unlisted")):
        landed = ca.describe_package_version(**in_target, packageVersion=version)["packageVersion"]
        assert (landed["revision"], landed["status"]) == (revisions[version], status), (
            f"{version} in the destination reads {(landed['revision'], landed['status'])!r}, "
            f"expected its source revision with status {status!r}"
        )
        served = ca.get_package_version_asset(**in_target, packageVersion=version, asset=_FILE)
        body = served["asset"].read()
        assert body == contents[version], (
            f"the destination serves {body!r} for {version}, expected {contents[version]!r}"
        )

    origin = ca.describe_package_version(**in_source, packageVersion="3.1.0")["packageVersion"]
    assert origin["status"] == "Unlisted", (
        f"the copy changed the source 3.1.0 status to {origin['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
