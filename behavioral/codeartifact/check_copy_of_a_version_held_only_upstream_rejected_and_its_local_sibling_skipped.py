"""copy-of-a-version-held-only-upstream-rejected-and-its-local-sibling-skipped."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-of-a-version-held-only-upstream-rejected-and-its-local-sibling-skipped"
GROUP = "copy-upstream-scope"
SERVICES = ["codeartifact"]

_NS = "fleetlib"
_PKG = "scheduler-core"
_LOCAL = "4.0.0"
_REMOTE = "4.2.0"


def _gone(undo, missing: str):
    """Cleanup that runs ``undo`` and treats only ``missing`` as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _patient_delete(fn) -> None:
    """Run a delete, waiting out the conflict a just-removed upstream link or repository leaves."""
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _publish(ca, domain, repo, version, body) -> None:
    ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=_PKG,
        packageVersion=version, assetContent=body, assetName="core.zip",
        assetSHA256=hashlib.sha256(body).hexdigest(),
    )


def _held(ca, domain, repo) -> list:
    found = []
    for page in ca.get_paginator("list_packages").paginate(domain=domain, repository=repo):
        found.extend(p["package"] for p in page["packages"])
    return found


def _copy(ca, domain, source, target, **extra):
    return ca.copy_package_versions(
        domain=domain, sourceRepository=source, destinationRepository=target, format="generic",
        namespace=_NS, package=_PKG, versions=[_LOCAL, _REMOTE], **extra)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """By default a copy sees only the source's own versions: one held only upstream fails NOT_FOUND
    and its local sibling is SKIPPED. includeFromUpstream reaches it once the package allows upstream.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/copy-package.html
    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/package-origin-controls.html
    """
    ca = ctx.client("codeartifact")
    tag = [{"key": "sim2real", "value": CHECK}]
    domain = ctx.unique_name("sim2real-cpup-").lower()
    upstream = ctx.unique_name("sim2real-cpup-base-")
    source = ctx.unique_name("sim2real-cpup-src-")
    target = ctx.unique_name("sim2real-cpup-tgt-")
    local_body = b"scheduler core built in the source repository\n"
    remote_body = b"scheduler core held by the upstream repository\n"

    ca.create_domain(domain=domain, tags=tag)
    ctx.on_cleanup(lambda: _patient_delete(lambda: ca.delete_domain(domain=domain)))
    ca.create_repository(domain=domain, repository=upstream, tags=tag)
    ctx.on_cleanup(lambda: _patient_delete(
        lambda: ca.delete_repository(domain=domain, repository=upstream)))
    ca.create_repository(domain=domain, repository=source, tags=tag,
                         upstreams=[{"repositoryName": upstream}])
    ctx.on_cleanup(_gone(lambda: ca.delete_repository(domain=domain, repository=source),
                         "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=target, tags=tag)
    ctx.on_cleanup(_gone(lambda: ca.delete_repository(domain=domain, repository=target),
                         "ResourceNotFoundException"))

    _publish(ca, domain, source, _LOCAL, local_body)
    _publish(ca, domain, upstream, _REMOTE, remote_body)

    refused = _copy(ca, domain, source, target)
    failures = {v: (e["errorCode"], e["errorMessage"]) for v, e in refused["failedVersions"].items()}
    expected = {
        _REMOTE: ("NOT_FOUND", f"Could not find version {_REMOTE}"),
        _LOCAL: ("SKIPPED", f"Version {_LOCAL} was skipped"),
    }
    assert failures == expected, (
        f"a copy without includeFromUpstream reported failures {failures!r}, expected {expected!r}"
    )
    assert refused["successfulVersions"] == {}, (
        f"the refused copy still reported copies: {refused['successfulVersions']!r}"
    )
    landed = _held(ca, domain, target)
    assert landed == [], f"the refused copy left packages in the destination: {landed!r}"

    pkg = ca.describe_package(domain=domain, repository=source, format="generic",
                              namespace=_NS, package=_PKG)["package"]
    origin = pkg["originConfiguration"]["restrictions"]
    assert origin == {"publish": "ALLOW", "upstream": "BLOCK"}, (
        f"a package first published directly has origin restrictions {origin!r}"
    )

    blocked = _copy(ca, domain, source, target, includeFromUpstream=True)
    failures = {v: (e["errorCode"], e["errorMessage"]) for v, e in blocked["failedVersions"].items()}
    assert failures == expected and blocked["successfulVersions"] == {}, (
        f"with includeFromUpstream but upstream BLOCK the copy reported {failures!r} failed and "
        f"{blocked['successfulVersions']!r} copied, expected {expected!r}"
    )
    landed = _held(ca, domain, target)
    assert landed == [], f"the copy under upstream BLOCK left packages behind: {landed!r}"

    ca.put_package_origin_configuration(
        domain=domain, repository=source, format="generic", namespace=_NS, package=_PKG,
        restrictions={"publish": "ALLOW", "upstream": "ALLOW"})

    accepted = _copy(ca, domain, source, target, includeFromUpstream=True)
    copied = {v: info["status"] for v, info in accepted["successfulVersions"].items()}
    assert copied == {_LOCAL: "Published", _REMOTE: "Published"}, (
        f"with includeFromUpstream and upstream ALLOW the copy reported {copied!r} copied and "
        f"{accepted['failedVersions']!r} failed"
    )
    for version, body in ((_LOCAL, local_body), (_REMOTE, remote_body)):
        got = ca.get_package_version_asset(
            domain=domain, repository=target, format="generic", namespace=_NS, package=_PKG,
            packageVersion=version, asset="core.zip")["asset"].read()
        assert got == body, f"destination {version} serves {got!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
