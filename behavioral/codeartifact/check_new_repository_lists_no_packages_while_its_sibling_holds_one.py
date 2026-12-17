"""new-repository-lists-no-packages-while-its-sibling-holds-one."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-repository-lists-no-packages-while-its-sibling-holds-one"
GROUP = "repository-contents"
SERVICES = ["codeartifact"]

_NS = "tidewater"
_PKG = "gauge"
_VERSION = "0.4.0"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _packages(ca, domain, repo) -> set:
    """Every ``(format, namespace, package)`` ListPackages reports for ``repo``."""
    return {
        (p["format"], p.get("namespace"), p["package"])
        for page in ca.get_paginator("list_packages").paginate(domain=domain, repository=repo)
        for p in page["packages"]
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A repository created in a domain that already holds a package elsewhere starts empty: it
    lists no packages and serves none of its sibling's, until a version is copied into it.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-nr-")
    holder = ctx.unique_name("sim2real-nr-full-")
    fresh = ctx.unique_name("sim2real-nr-new-")
    stamp = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=stamp)
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=holder, tags=stamp)
    ctx.on_cleanup(_teardown(lambda: ca.delete_repository(domain=domain, repository=holder),
                             "ResourceNotFoundException"))

    body = b"gauge reading\n"
    ca.publish_package_version(
        domain=domain, repository=holder, format="generic", namespace=_NS, package=_PKG,
        packageVersion=_VERSION, assetContent=body, assetName="gauge.txt",
        assetSHA256=hashlib.sha256(body).hexdigest(),
    )
    own = ("generic", _NS, _PKG)
    held = _packages(ca, domain, holder)
    assert held == {own}, f"the sibling repository lists {sorted(held)!r}, expected {[own]!r}"

    created = ca.create_repository(domain=domain, repository=fresh, tags=stamp)["repository"]
    ctx.on_cleanup(_teardown(lambda: ca.delete_repository(domain=domain, repository=fresh),
                             "ResourceNotFoundException"))
    assert (created["name"], created["domainName"], created["upstreams"]) == (fresh, domain, []), (
        f"CreateRepository answered {created!r}")

    empty = _packages(ca, domain, fresh)
    assert empty == set(), f"the new repository lists {sorted(empty)!r}, expected no packages"

    absent = (
        "ResourceNotFoundException",
        f"The generic package '{_PKG}' with namespace '{_NS}' does not exist in repository "
        f"'{fresh}'.",
    )
    got = _refusal(lambda: ca.list_package_versions(
        domain=domain, repository=fresh, format="generic", namespace=_NS, package=_PKG))
    assert got == absent, f"ListPackageVersions in the new repository gave {got!r}, expected {absent!r}"

    copied = ca.copy_package_versions(
        domain=domain, sourceRepository=holder, destinationRepository=fresh, format="generic",
        namespace=_NS, package=_PKG, versions=[_VERSION])
    assert set(copied["successfulVersions"]) == {_VERSION} and copied["failedVersions"] == {}, (
        f"copying into the new repository answered {copied!r}")
    now = _packages(ca, domain, fresh)
    assert now == {own}, f"after the copy the new repository lists {sorted(now)!r}, expected {[own]!r}"
    served = ca.get_package_version_asset(
        domain=domain, repository=fresh, format="generic", namespace=_NS, package=_PKG,
        packageVersion=_VERSION, asset="gauge.txt")["asset"].read()
    assert served == body, f"the copied asset reads {served!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
