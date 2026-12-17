"""asset-read-pinned-to-a-superseded-revision-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asset-read-pinned-to-a-superseded-revision-rejected"
GROUP = "generic-assets"
SERVICES = ["codeartifact"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_NAMESPACE = "probe-assets"
_VERSION = "2.4.0"
_FIRST = b"first asset: manifest line one\n"
_SECOND = b"second asset: \x00\x01\x02 binary tail\n"


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _not_latest(requested: str, latest: str) -> tuple:
    """The refusal for an asset read pinned to ``requested`` while ``latest`` is current."""
    return (
        "ConflictException",
        "Requested versionRevision is not the latest versionRevision in package. "
        f"versionRevision = '{requested}', packageVersionRevision = '{latest}'.",
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each published asset gives its version a new revision; an asset read pinned to the current
    revision serves the bytes, and one pinned to a superseded or never-issued revision is refused.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-rv-").lower()
    repo = ctx.unique_name("sim2real-assets-")
    package = ctx.unique_name("pkg-")
    scope = {"format": "generic", "namespace": _NAMESPACE, "package": package}

    ca.create_domain(domain=domain, tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=repo, tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: ca.delete_repository(domain=domain, repository=repo),
            "ResourceNotFoundException",
        )
    )

    ctx.on_cleanup(
        _teardown(
            lambda: ca.delete_package(domain=domain, repository=repo, **scope),
            "ResourceNotFoundException",
        )
    )
    first = ca.publish_package_version(
        domain=domain, repository=repo, packageVersion=_VERSION, assetContent=_FIRST,
        assetName="first.txt", assetSHA256=hashlib.sha256(_FIRST).hexdigest(), unfinished=True,
        **scope,
    )
    second = ca.publish_package_version(
        domain=domain, repository=repo, packageVersion=_VERSION, assetContent=_SECOND,
        assetName="second.bin", assetSHA256=hashlib.sha256(_SECOND).hexdigest(), **scope,
    )
    early, current = first["versionRevision"], second["versionRevision"]
    assert early != current, f"adding a second asset left the revision at {current!r}"

    described = ca.describe_package_version(
        domain=domain, repository=repo, packageVersion=_VERSION, **scope
    )["packageVersion"]
    assert described["revision"] == current, (
        f"DescribePackageVersion reports revision {described['revision']!r}, "
        f"expected the latest publish's {current!r}"
    )

    served = ca.get_package_version_asset(
        domain=domain, repository=repo, packageVersion=_VERSION, asset="first.txt",
        packageVersionRevision=current, **scope,
    )
    body = served["asset"].read()
    assert body == _FIRST, f"the pinned read served {len(body)} bytes that differ from the asset"
    assert served["packageVersionRevision"] == current, (
        f"the pinned read reports revision {served['packageVersionRevision']!r}, expected {current!r}"
    )

    stale = _refusal(
        lambda: ca.get_package_version_asset(
            domain=domain, repository=repo, packageVersion=_VERSION, asset="first.txt",
            packageVersionRevision=early, **scope,
        )
    )
    assert stale == _not_latest(early, current), f"a read pinned to the earlier revision gave {stale!r}"

    bogus = "never-issued-" + hashlib.sha256(package.encode()).hexdigest()[:20]
    unknown = _refusal(
        lambda: ca.get_package_version_asset(
            domain=domain, repository=repo, packageVersion=_VERSION, asset="first.txt",
            packageVersionRevision=bogus, **scope,
        )
    )
    assert unknown == _not_latest(bogus, current), (
        f"a read pinned to a never-issued revision gave {unknown!r}"
    )

    # The refusals left the version readable: an unpinned read of the other asset still serves.
    latest = ca.get_package_version_asset(
        domain=domain, repository=repo, packageVersion=_VERSION, asset="second.bin", **scope
    )
    tail = latest["asset"].read()
    assert tail == _SECOND, f"the unpinned read served {len(tail)} bytes that differ from the asset"
    assert latest["packageVersionRevision"] == current, (
        f"the unpinned read reports revision {latest['packageVersionRevision']!r}, expected {current!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
