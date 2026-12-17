"""delete-package-response-reports-the-origin-restrictions-it-held."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-package-response-reports-the-origin-restrictions-it-held"
GROUP = "package-lifecycle"
SERVICES = ["codeartifact"]

_NS = "orchard"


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


def _publish(ca, domain, repo, package, version, body: bytes):
    return ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=package,
        packageVersion=version, assetContent=body, assetName="payload.bin",
        assetSHA256=hashlib.sha256(body).hexdigest(),
    )


def _origin(ca, domain, repo, package) -> dict:
    described = ca.describe_package(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=package)
    return described["package"]["originConfiguration"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeletePackage answers with the package it removed, carrying the origin restrictions it held,
    and the name is then gone; a re-publish starts again from the default restrictions.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-dp-")
    repo = ctx.unique_name("sim2real-dp-repo-")
    stamp = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=stamp)
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=repo, tags=stamp)
    ctx.on_cleanup(_teardown(lambda: ca.delete_repository(domain=domain, repository=repo),
                             "ResourceNotFoundException"))

    locked, plain = "locked-widget", "plain-widget"
    _publish(ca, domain, repo, locked, "1.0.0", b"locked widget bytes\n")
    _publish(ca, domain, repo, plain, "1.0.0", b"plain widget bytes\n")

    default_origin = _origin(ca, domain, repo, plain)
    put = ca.put_package_origin_configuration(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=locked,
        restrictions={"publish": "BLOCK", "upstream": "ALLOW"})
    set_origin = {"restrictions": {"publish": "BLOCK", "upstream": "ALLOW"}}
    assert put["originConfiguration"] == set_origin, (
        f"PutPackageOriginConfiguration answered {put['originConfiguration']!r}")
    assert default_origin != set_origin, (
        f"the untouched package already reports the restrictions set on its sibling: "
        f"{default_origin!r}")

    removed = ca.delete_package(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=locked)
    assert removed["deletedPackage"] == {
        "format": "generic", "namespace": _NS, "package": locked, "originConfiguration": set_origin,
    }, f"DeletePackage reported {removed['deletedPackage']!r}"

    removed_plain = ca.delete_package(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=plain)
    assert removed_plain["deletedPackage"] == {
        "format": "generic", "namespace": _NS, "package": plain,
        "originConfiguration": default_origin,
    }, f"DeletePackage of the default-restricted package reported {removed_plain['deletedPackage']!r}"

    missing = (
        "ResourceNotFoundException",
        f"Package not found in repository. Package = {{format=generic, name={locked}}}",
    )
    got = _refusal(lambda: ca.describe_package(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=locked))
    assert got == missing, f"DescribePackage after the delete gave {got!r}, expected {missing!r}"
    # A repeated delete of a name that is gone succeeds and names no package.
    again = ca.delete_package(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=locked)
    body = {k: v for k, v in again.items() if k != "ResponseMetadata"}
    assert body == {}, f"a second DeletePackage of the deleted package answered {body!r}"

    listed = {
        p["package"]
        for page in ca.get_paginator("list_packages").paginate(
            domain=domain, repository=repo, format="generic", namespace=_NS)
        for p in page["packages"]
    }
    assert listed == set(), f"ListPackages still names {sorted(listed)!r} after both deletes"

    reborn = _publish(ca, domain, repo, locked, "1.0.0", b"locked widget bytes, again\n")
    assert reborn["status"] == "Published", f"re-publishing gave status {reborn['status']!r}"
    reborn_origin = _origin(ca, domain, repo, locked)
    assert reborn_origin == default_origin, (
        f"the package re-created after its delete reports {reborn_origin!r}, "
        f"expected the default {default_origin!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
