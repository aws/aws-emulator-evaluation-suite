"""copy-to-a-repository-name-held-only-by-another-domain-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-to-a-repository-name-held-only-by-another-domain-rejected"
GROUP = "copy-domain-scope"
SERVICES = ["codeartifact"]

_NS = "promo"
_PKG = "bundle-alpha"
_VER = "3.1.4"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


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


def _packages(ca, domain: str, repo: str) -> list:
    names = []
    for page in ca.get_paginator("list_packages").paginate(domain=domain, repository=repo):
        names.extend((p.get("namespace"), p["package"]) for p in page["packages"])
    return names


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyPackageVersions resolves its destination inside the source's domain: a repository name
    held only by another domain is refused with ResourceNotFoundException and receives nothing.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/copy-package.html
    """
    ca = ctx.client("codeartifact")
    tag = [{"key": "sim2real", "value": CHECK}]
    home = ctx.unique_name("sim2real-cpdom-home-").lower()
    other = ctx.unique_name("sim2real-cpdom-other-").lower()
    source = ctx.unique_name("sim2real-cpdom-src-")
    target = ctx.unique_name("sim2real-cpdom-tgt-")
    body = b"release candidate payload for promotion\n"

    ca.create_domain(domain=home, tags=tag)
    ctx.on_cleanup(lambda: _drop_domain(ca, home))
    ca.create_domain(domain=other, tags=tag)
    ctx.on_cleanup(lambda: _drop_domain(ca, other))

    ca.create_repository(domain=home, repository=source, tags=tag)
    ctx.on_cleanup(_gone(lambda: ca.delete_repository(domain=home, repository=source),
                         "ResourceNotFoundException"))
    ca.create_repository(domain=other, repository=target, tags=tag)
    ctx.on_cleanup(_gone(lambda: ca.delete_repository(domain=other, repository=target),
                         "ResourceNotFoundException"))

    ca.publish_package_version(
        domain=home, repository=source, format="generic", namespace=_NS, package=_PKG,
        packageVersion=_VER, assetContent=body, assetName="bundle.tar",
        assetSHA256=hashlib.sha256(body).hexdigest(),
    )

    got = _refusal(lambda: ca.copy_package_versions(
        domain=home, sourceRepository=source, destinationRepository=target, format="generic",
        namespace=_NS, package=_PKG, versions=[_VER]))
    want = ("ResourceNotFoundException",
            f"Repository not found. Repository '{target}' in domain '{home}' owned by account "
            f"'{ctx.account}' does not exist.")
    assert got == want, f"copy naming a repository of another domain gave {got!r}, expected {want!r}"

    stray = _packages(ca, other, target)
    assert stray == [], f"the other domain's same-named repository received packages: {stray!r}"

    ca.create_repository(domain=home, repository=target, tags=tag)
    ctx.on_cleanup(_gone(lambda: ca.delete_repository(domain=home, repository=target),
                         "ResourceNotFoundException"))

    done = ca.copy_package_versions(
        domain=home, sourceRepository=source, destinationRepository=target, format="generic",
        namespace=_NS, package=_PKG, versions=[_VER])
    copied = {v: info["status"] for v, info in done["successfulVersions"].items()}
    assert copied == {_VER: "Published"} and done["failedVersions"] == {}, (
        f"once the destination exists in the same domain the copy reported {copied!r} copied "
        f"and {done['failedVersions']!r} failed, expected {_VER} Published"
    )

    read = ca.get_package_version_asset(
        domain=home, repository=target, format="generic", namespace=_NS, package=_PKG,
        packageVersion=_VER, asset="bundle.tar")["asset"].read()
    assert read == body, f"the same-domain destination serves {read!r}, expected {body!r}"

    still = _packages(ca, other, target)
    assert still == [], f"the copy inside one domain reached the other domain's repository: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
