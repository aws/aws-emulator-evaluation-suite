"""origin-configuration-on-an-unpublished-name-creates-a-versionless-package."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-configuration-on-an-unpublished-name-creates-a-versionless-package"
GROUP = "package-origin"
SERVICES = ["codeartifact"]

_NS = "reserved"
_NAME = "placeholder"
_PAYLOAD = b"first content allowed once publishing opens\n"


def _cleanup_call(undo, *absent: str):
    """Cleanup wrapper: only the listed absent codes count as already done."""

    def invoke() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return invoke


def _remove_domain(ca, domain: str) -> None:
    """DeleteDomain; ConflictException is waited out with backoff while repositories go away."""
    delay = 1.0
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; returning normally fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _versions(ca, domain: str, repo: str) -> list[str]:
    pages = ca.get_paginator("list_package_versions").paginate(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=_NAME
    )
    return sorted(v["version"] for page in pages for v in page["versions"])


def _until(read, want, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: {got!r} after {budget_s}s, expected {want!r}")
        time.sleep(1.0)


def _publish(ca, domain: str, repo: str):
    return ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=_NAME,
        packageVersion="1.0.0", assetName="placeholder.txt", assetContent=_PAYLOAD,
        assetSHA256=hashlib.sha256(_PAYLOAD).hexdigest(),
    )


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutPackageOriginConfiguration on a name never published creates that package with no
    versions and its restrictions stored and enforced: publish=BLOCK refuses, ALLOW admits 1.0.0.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/package-origin-controls.html
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-oc-").lower()
    repo = ctx.unique_name("sim2real-oc-repo-")
    label = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(lambda: _remove_domain(ca, domain))
    ca.create_repository(domain=domain, repository=repo, tags=label)
    ctx.on_cleanup(_cleanup_call(
        lambda: ca.delete_repository(domain=domain, repository=repo), "ResourceNotFoundException"))

    before = _refused(lambda: ca.describe_package(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=_NAME
    ))
    assert before == (
        "ResourceNotFoundException",
        f"Package not found in repository. Package = {{format=generic, name={_NAME}}}",
    ), f"the unpublished name described as {before!r}"

    blocked = {"publish": "BLOCK", "upstream": "BLOCK"}
    put = ca.put_package_origin_configuration(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=_NAME,
        restrictions=blocked,
    )
    assert put["originConfiguration"]["restrictions"] == blocked, (
        f"PutPackageOriginConfiguration echoed {put['originConfiguration']!r}"
    )

    package = ca.describe_package(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=_NAME
    )["package"]
    assert (package.get("namespace"), package["name"]) == (_NS, _NAME), (
        f"the configured package described as {package!r}"
    )
    assert package["originConfiguration"]["restrictions"] == blocked, (
        f"DescribePackage reported restrictions {package['originConfiguration']!r}"
    )
    assert _versions(ca, domain, repo) == [], "a package made by origin configuration has versions"

    refusal = _refused(lambda: _publish(ca, domain, repo))
    assert refusal == (
        "ValidationException",
        "This package is configured to block new versions from being published.",
    ), f"publishing into the blocked package gave {refusal!r}"
    assert _versions(ca, domain, repo) == [], "the refused publish still stored a version"

    opened = {"publish": "ALLOW", "upstream": "BLOCK"}
    reput = ca.put_package_origin_configuration(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=_NAME,
        restrictions=opened,
    )
    assert reput["originConfiguration"]["restrictions"] == opened, (
        f"the second PutPackageOriginConfiguration echoed {reput['originConfiguration']!r}"
    )
    stored = ca.describe_package(
        domain=domain, repository=repo, format="generic", namespace=_NS, package=_NAME
    )["package"]["originConfiguration"]["restrictions"]
    assert stored == opened, f"DescribePackage after ALLOW reported restrictions {stored!r}"
    published = _publish(ca, domain, repo)
    assert published["status"] == "Published", f"publish after ALLOW gave {published['status']!r}"
    _until(lambda: _versions(ca, domain, repo), ["1.0.0"], "versions after opening publish")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
