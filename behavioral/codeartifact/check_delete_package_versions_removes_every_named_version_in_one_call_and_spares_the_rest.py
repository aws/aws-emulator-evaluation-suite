"""delete-package-versions-removes-every-named-version-in-one-call-and-spares-the-rest."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-package-versions-removes-every-named-version-in-one-call-and-spares-the-rest"
GROUP = "version-delete"
SERVICES = ["codeartifact"]

_GROUP_ID = "batches"
_FILE = "data.txt"
# PackageVersionRevision: 1 to 50 non-whitespace characters.
_REVISION = re.compile(r"\S{1,50}")
# The repository id in the asset refusal; no API returns it.
_REPO_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _cleanup_call(action, *gone_codes):
    """A teardown for ``action``; it returns quietly only on the resource's not-found codes."""

    def teardown() -> None:
        try:
            action()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return teardown


def _domain_delete(ca, name) -> None:
    """Delete the domain, retrying its ConflictException with backoff at most eight times."""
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


def _rejection(call):
    """(code, message) for a call that must be refused; success raises with the response."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused but returned {answer!r}")


def _versions(ca, coords):
    pages = ca.get_paginator("list_package_versions").paginate(**coords)
    return sorted(v["version"] for page in pages for v in page["versions"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """One DeletePackageVersions call naming two of three versions deletes both, reporting each with
    its own revision, while the unnamed version keeps its revision and serves its bytes.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-vdel-").lower()
    repo = ctx.unique_name("sim2real-vdel-repo-")
    package = ctx.unique_name("feed-")
    label = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(_cleanup_call(lambda: _domain_delete(ca, domain), "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=repo, tags=label)
    ctx.on_cleanup(_cleanup_call(
        lambda: ca.delete_repository(domain=domain, repository=repo), "ResourceNotFoundException"))

    coords = {"domain": domain, "repository": repo, "format": "generic",
              "namespace": _GROUP_ID, "package": package}
    revisions = {}
    contents = {}
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        contents[version] = f"payload for {version}".encode()
        out = ca.publish_package_version(
            **coords, packageVersion=version, assetName=_FILE, assetContent=contents[version],
            assetSHA256=hashlib.sha256(contents[version]).hexdigest(),
        )
        revisions[version] = out["versionRevision"]
        assert isinstance(revisions[version], str) and _REVISION.fullmatch(revisions[version]), (
            f"publishing {version} returned revision {revisions[version]!r}, not 1-50 non-space chars"
        )
    assert len(set(revisions.values())) == 3, f"three publishes gave revisions {revisions!r}"
    assert _versions(ca, coords) == ["1.0.0", "1.1.0", "2.0.0"], (
        f"before the delete the package lists {_versions(ca, coords)!r}"
    )

    result = ca.delete_package_versions(**coords, versions=["1.0.0", "1.1.0"])
    assert result["failedVersions"] == {}, f"the delete reported failures {result['failedVersions']!r}"
    expected = {v: {"revision": revisions[v], "status": "Deleted"} for v in ("1.0.0", "1.1.0")}
    assert result["successfulVersions"] == expected, (
        f"successfulVersions was {result['successfulVersions']!r}, expected {expected!r}"
    )

    remaining = _versions(ca, coords)
    assert remaining == ["2.0.0"], f"after deleting two versions the package lists {remaining!r}"
    for version in ("1.0.0", "1.1.0"):
        got = _rejection(lambda v=version: ca.describe_package_version(
            **coords, packageVersion=v))
        assert got == (
            "ResourceNotFoundException",
            f"The generic package '{package}' with namespace '{_GROUP_ID}' "
            f"does not exist in repository '{repo}'.",
        ), (
            f"describing deleted {version} answered {got!r}"
        )
        code, msg = _rejection(lambda v=version: ca.get_package_version_asset(
            **coords, packageVersion=v, asset=_FILE))
        head = "Package version not found in repo. repoId = '"
        tail = (f"', packageCoordinate = 'PackageVersionCoordinateEntity{{name={package}, "
                f"type=GENERIC, namespace={_GROUP_ID}, version={version}, "
                f"displayName={_GROUP_ID}/{package}/{version}}}'.")
        assert code == "ResourceNotFoundException" and msg.startswith(head) and msg.endswith(tail), (
            f"reading the asset of deleted {version} answered {(code, msg)!r}"
        )
        assert _REPO_ID.fullmatch(msg[len(head):-len(tail)]), (
            f"the asset refusal for {version} names a repository id of unexpected shape: {msg!r}"
        )

    kept = ca.describe_package_version(**coords, packageVersion="2.0.0")["packageVersion"]
    assert (kept["revision"], kept["status"]) == (revisions["2.0.0"], "Published"), (
        f"the spared version reads back as {(kept['revision'], kept['status'])!r}"
    )
    served = ca.get_package_version_asset(**coords, packageVersion="2.0.0", asset=_FILE)
    body = served["asset"].read()
    assert body == contents["2.0.0"], f"2.0.0 serves {body!r}, expected {contents['2.0.0']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
