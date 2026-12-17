"""copy-package-versions-over-a-differing-destination-version-rejected-until-overwrite."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'copy-package-versions-over-a-differing-destination-version-rejected-until-overwrite'
GROUP = 'copy'
SERVICES = ['codeartifact']

NS = "tooling"
PKG = "lint-rules"
ASSET = "rules.json"
ABSENT = "ResourceNotFoundException"
REVISION = re.compile(r"\S{1,50}")


def _guarded(delete, *absent: str):
    """A teardown in which any error but the named not-found codes propagates."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent:
                return
            raise

    return go


def _domain_gone(ca, domain: str) -> None:
    """Delete the domain once its repositories are gone; Conflict while they settle is retried."""
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == ABSENT:
                return
            if code != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _put(ca, domain: str, repo: str, version: str, content: bytes, scope: dict) -> str:
    """Publish one generic asset and return the new version's revision."""
    out = ca.publish_package_version(
        domain=domain, repository=repo, packageVersion=version, assetContent=content,
        assetName=ASSET, assetSHA256=hashlib.sha256(content).hexdigest(), **scope)
    rev = out["versionRevision"]
    assert isinstance(rev, str) and REVISION.fullmatch(rev), (
        f"publishing {version} returned revision {rev!r}, expected 1-50 non-space characters"
    )
    return rev


def _held(ca, domain: str, repo: str, version: str, scope: dict):
    """(revision, asset bytes) of ``version`` in ``repo``."""
    rev = ca.describe_package_version(
        domain=domain, repository=repo, packageVersion=version, **scope)["packageVersion"]["revision"]
    data = ca.get_package_version_asset(
        domain=domain, repository=repo, packageVersion=version, asset=ASSET, **scope)["asset"].read()
    return rev, data


def _refused(fn):
    """The (code, message) of the refusal; an accepted call is a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A copy onto a destination version with different content fails ALREADY_EXISTS, skips its
    sibling and leaves the destination untouched; the same copy with allowOverwrite replaces the
    destination's bytes and revision with the source's.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-cpover-")
    src = ctx.unique_name("sim2real-stage-")
    dst = ctx.unique_name("sim2real-release-")
    marker = [{"key": "sim2real", "value": CHECK}]
    scope = {"format": "generic", "namespace": NS, "package": PKG}

    ca.create_domain(domain=domain, tags=marker)
    ctx.on_cleanup(lambda: _domain_gone(ca, domain))
    for repo in (src, dst):
        ca.create_repository(domain=domain, repository=repo, tags=marker)
        ctx.on_cleanup(_guarded(
            lambda r=repo: ca.delete_repository(domain=domain, repository=r), ABSENT))

    staged = b'{"rules": ["no-tabs", "max-line-100"]}\n'
    local = b'{"rules": ["no-tabs"]}\n'
    rev_src = _put(ca, domain, src, "5.0.0", staged, scope)
    rev_next = _put(ca, domain, src, "5.1.0", b'{"rules": []}\n', scope)
    rev_dst = _put(ca, domain, dst, "5.0.0", local, scope)
    assert rev_src != rev_dst, f"different content gave one revision {rev_src!r}"

    blocked = ca.copy_package_versions(
        domain=domain, sourceRepository=src, destinationRepository=dst,
        versions=["5.0.0", "5.1.0"], **scope)
    assert blocked["successfulVersions"] == {}, (
        f"a copy over differing content still copied {blocked['successfulVersions']!r}"
    )
    assert blocked["failedVersions"] == {
        "5.0.0": {"errorCode": "ALREADY_EXISTS", "errorMessage": "Version 5.0.0 already exists"},
        "5.1.0": {"errorCode": "SKIPPED", "errorMessage": "Version 5.1.0 was skipped"},
    }, f"failedVersions was {blocked['failedVersions']!r}"

    assert _held(ca, domain, dst, "5.0.0", scope) == (rev_dst, local), (
        f"the refused copy changed the destination's 5.0.0 to "
        f"{_held(ca, domain, dst, '5.0.0', scope)!r}"
    )
    skipped = _refused(lambda: ca.describe_package_version(
        domain=domain, repository=dst, packageVersion="5.1.0", **scope))
    assert skipped == (ABSENT, f"The generic package '{PKG}' with namespace '{NS}' does not "
                               f"exist in repository '{dst}'."), (
        f"reading the skipped 5.1.0 in the destination gave {skipped!r}"
    )

    forced = ca.copy_package_versions(
        domain=domain, sourceRepository=src, destinationRepository=dst,
        versions=["5.0.0", "5.1.0"], allowOverwrite=True, **scope)
    assert forced["failedVersions"] == {}, (
        f"the overwrite copy failed: {forced['failedVersions']!r}"
    )
    assert forced["successfulVersions"] == {
        "5.0.0": {"revision": rev_src, "status": "Published"},
        "5.1.0": {"revision": rev_next, "status": "Published"},
    }, f"successfulVersions was {forced['successfulVersions']!r}"
    assert _held(ca, domain, dst, "5.0.0", scope) == (rev_src, staged), (
        f"after the overwrite the destination's 5.0.0 is "
        f"{_held(ca, domain, dst, '5.0.0', scope)!r}, expected the source revision and bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
