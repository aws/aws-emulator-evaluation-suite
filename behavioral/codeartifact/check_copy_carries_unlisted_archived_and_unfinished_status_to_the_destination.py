"""copy-carries-unlisted-archived-and-unfinished-status-to-the-destination."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-carries-unlisted-archived-and-unfinished-status-to-the-destination"
GROUP = "copy-status"
SERVICES = ["codeartifact"]

SPACE = "lifecycle"
PKG = "staged-lib"
WANT = {"2.0.0": "Unlisted", "2.1.0": "Archived", "2.2.0": "Unfinished"}


def _remove(call, budget_s=120.0):
    """Delete with backoff while CodeArtifact answers Conflict; not-found is already removed."""
    give_up = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > give_up:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)


def _listing(ca, domain, repo, coords, **filters):
    """{version: (status, revision)} across every page of ListPackageVersions."""
    seen = {}
    for page in ca.get_paginator("list_package_versions").paginate(
            domain=domain, repository=repo, **coords, **filters):
        seen.update({v["version"]: (v["status"], v["revision"]) for v in page["versions"]})
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyPackageVersions keeps each version's status: Unlisted, Archived and Unfinished versions
    land in the destination with that status and their revision, and a status filter finds them.
    """
    ca = ctx.client("codeartifact")
    owner_tag = [{"key": "sim2real", "value": CHECK}]
    domain = ctx.unique_name("sim2real-stat-").lower()
    ca.create_domain(domain=domain, tags=owner_tag)
    ctx.on_cleanup(lambda: _remove(lambda: ca.delete_domain(domain=domain)))
    origin_repo = ctx.unique_name("sim2real-stat-src-")
    ca.create_repository(domain=domain, repository=origin_repo, tags=owner_tag)
    ctx.on_cleanup(lambda: _remove(
        lambda: ca.delete_repository(domain=domain, repository=origin_repo)))
    copy_repo = ctx.unique_name("sim2real-stat-dst-")
    ca.create_repository(domain=domain, repository=copy_repo, tags=owner_tag)
    ctx.on_cleanup(lambda: _remove(
        lambda: ca.delete_repository(domain=domain, repository=copy_repo)))
    coords = {"format": "generic", "namespace": SPACE, "package": PKG}

    for version, status in WANT.items():
        body = f"{PKG} {version}\n".encode()
        ca.publish_package_version(
            domain=domain, repository=origin_repo, packageVersion=version, assetContent=body,
            assetName="lib.tgz", assetSHA256=hashlib.sha256(body).hexdigest(),
            **({"unfinished": True} if status == "Unfinished" else {}), **coords)
    for version, status in WANT.items():
        if status == "Unfinished":
            continue
        moved = ca.update_package_versions_status(
            domain=domain, repository=origin_repo, versions=[version], targetStatus=status,
            **coords)
        assert moved["failedVersions"] == {}, (
            f"moving {version} to {status} failed: {moved['failedVersions']!r}"
        )

    source = _listing(ca, domain, origin_repo, coords)
    assert {v: s for v, (s, _) in source.items()} == WANT, (
        f"the source lists statuses {source!r}, expected {WANT!r}"
    )
    for version, (_, revision) in source.items():
        assert isinstance(revision, str) and re.fullmatch(r"\S{1,50}", revision), (
            f"the source lists {version} with revision {revision!r}"
        )

    copied = ca.copy_package_versions(
        domain=domain, sourceRepository=origin_repo, destinationRepository=copy_repo,
        versions=sorted(WANT), **coords)
    assert copied["failedVersions"] == {}, f"the copy reported {copied['failedVersions']!r}"
    expected = {v: {"revision": source[v][1], "status": s} for v, s in WANT.items()}
    assert copied["successfulVersions"] == expected, (
        f"successfulVersions was {copied['successfulVersions']!r}, expected {expected!r}"
    )

    for version, status in WANT.items():
        one = ca.describe_package_version(
            domain=domain, repository=copy_repo, packageVersion=version, **coords)["packageVersion"]
        got = (one["status"], one["revision"], one["origin"]["domainEntryPoint"].get("repositoryName"))
        assert got == (status, source[version][1], origin_repo), (
            f"the destination describes {version} as {got!r}, expected {status} at the source "
            f"revision with the source as its origin"
        )

    archived = _listing(ca, domain, copy_repo, coords, status="Archived")
    assert sorted(archived) == ["2.1.0"], (
        f"the destination's Archived filter returned {sorted(archived)!r}, expected ['2.1.0']"
    )
    unfinished = _listing(ca, domain, copy_repo, coords, status="Unfinished")
    assert sorted(unfinished) == ["2.2.0"], (
        f"the destination's Unfinished filter returned {sorted(unfinished)!r}, expected ['2.2.0']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
