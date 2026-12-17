"""copy-carries-several-versions-of-the-named-package-and-leaves-its-sibling."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-carries-several-versions-of-the-named-package-and-leaves-its-sibling"
GROUP = "copy-scope"
SERVICES = ["codeartifact"]

_NS = "toolchain"
_FIRST = "linker"
_SECOND = "loader"
_SHARED = "2.0.0"
_LATER = "2.1.0"


def _gone(undo, missing: str):
    """Cleanup that runs ``undo`` and treats only ``missing`` as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _drop_domain(ca, name: str) -> None:
    """DeleteDomain, waiting out the conflict while just-deleted repositories still count."""
    for attempt in range(10):
        try:
            ca.delete_domain(domain=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _publish(ca, domain, repo, package, version, body) -> None:
    ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=package,
        packageVersion=version, assetContent=body, assetName="artifact.bin",
        assetSHA256=hashlib.sha256(body).hexdigest(),
    )


def _package_names(ca, domain, repo) -> set:
    names = set()
    for page in ca.get_paginator("list_packages").paginate(domain=domain, repository=repo):
        names.update(p["package"] for p in page["packages"])
    return names


def _versions(ca, domain, repo, package) -> set:
    seen = set()
    pages = ca.get_paginator("list_package_versions").paginate(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=package)
    for page in pages:
        seen.update(v["version"] for v in page["versions"])
    return seen


def _asset(ca, domain, repo, package, version) -> bytes:
    return ca.get_package_version_asset(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=package,
        packageVersion=version, asset="artifact.bin")["asset"].read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """One CopyPackageVersions call copies several versions of the one package it names, while a
    sibling package sharing a version string stays behind until a call of its own names it.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/copy-package.html
    """
    ca = ctx.client("codeartifact")
    tag = [{"key": "sim2real", "value": CHECK}]
    domain = ctx.unique_name("sim2real-cpone-").lower()
    source = ctx.unique_name("sim2real-cpone-src-")
    target = ctx.unique_name("sim2real-cpone-tgt-")
    bodies = {
        (_FIRST, _SHARED): b"linker build two-zero\n",
        (_FIRST, _LATER): b"linker build two-one\n",
        (_SECOND, _SHARED): b"loader build two-zero\n",
    }

    ca.create_domain(domain=domain, tags=tag)
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    ca.create_repository(domain=domain, repository=source, tags=tag)
    ctx.on_cleanup(_gone(lambda: ca.delete_repository(domain=domain, repository=source),
                         "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=target, tags=tag)
    ctx.on_cleanup(_gone(lambda: ca.delete_repository(domain=domain, repository=target),
                         "ResourceNotFoundException"))

    for (package, version), body in bodies.items():
        _publish(ca, domain, source, package, version, body)

    first = ca.copy_package_versions(
        domain=domain, sourceRepository=source, destinationRepository=target, format="generic",
        namespace=_NS, package=_FIRST, versions=[_SHARED, _LATER])
    copied = {v: info["status"] for v, info in first["successfulVersions"].items()}
    assert copied == {_SHARED: "Published", _LATER: "Published"}, (
        f"copying two versions of {_FIRST!r} in one call reported {copied!r} copied"
    )
    assert first["failedVersions"] == {}, f"the copy reported failures: {first['failedVersions']!r}"

    held = _package_names(ca, domain, target)
    assert held == {_FIRST}, (
        f"after copying only {_FIRST!r} the destination lists packages {sorted(held)!r}"
    )
    assert _versions(ca, domain, target, _FIRST) == {_SHARED, _LATER}, (
        f"destination versions of {_FIRST!r}: {sorted(_versions(ca, domain, target, _FIRST))!r}"
    )
    for version in (_SHARED, _LATER):
        got = _asset(ca, domain, target, _FIRST, version)
        assert got == bodies[(_FIRST, version)], (
            f"{_FIRST} {version} in the destination serves {got!r}, "
            f"expected {bodies[(_FIRST, version)]!r}"
        )

    second = ca.copy_package_versions(
        domain=domain, sourceRepository=source, destinationRepository=target, format="generic",
        namespace=_NS, package=_SECOND, versions=[_SHARED])
    copied = {v: info["status"] for v, info in second["successfulVersions"].items()}
    assert copied == {_SHARED: "Published"} and second["failedVersions"] == {}, (
        f"the separate call for {_SECOND!r} reported {copied!r} copied and "
        f"{second['failedVersions']!r} failed"
    )

    held = _package_names(ca, domain, target)
    assert held == {_FIRST, _SECOND}, f"after both calls the destination lists {sorted(held)!r}"
    got = _asset(ca, domain, target, _SECOND, _SHARED)
    assert got == bodies[(_SECOND, _SHARED)], (
        f"{_SECOND} {_SHARED} in the destination serves {got!r}, not its own bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
