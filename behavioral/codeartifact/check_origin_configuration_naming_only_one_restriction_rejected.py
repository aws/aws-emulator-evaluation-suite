"""origin-configuration-naming-only-one-restriction-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-configuration-naming-only-one-restriction-rejected"
GROUP = "package-origin"
SERVICES = ["codeartifact"]

_TARGET = {"format": "generic", "namespace": "half", "package": "partial"}


def _undo_later(undo, *absent: str):
    """Cleanup callable: the resource's not-found codes mean done, anything else is raised."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _domain_gone(ca, domain: str) -> None:
    """DeleteDomain, retried with backoff on ConflictException while repositories finish deleting."""
    pause = 1.0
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
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of what ``fn`` raises; success is a failure of the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, it returned {reply!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutPackageOriginConfiguration carrying only the publish restriction is refused and creates no
    package; the same call carrying publish and upstream creates it with both stored.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/APIReference/API_PutPackageOriginConfiguration.html
    """
    ca = ctx.client("codeartifact")
    # The SDK would refuse the incomplete restrictions locally; the service must answer it.
    raw = ctx.client("codeartifact", config=Config(parameter_validation=False))
    domain = ctx.unique_name("sim2real-hr-").lower()
    repo = ctx.unique_name("sim2real-hr-repo-")
    label = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(lambda: _domain_gone(ca, domain))
    ca.create_repository(domain=domain, repository=repo, tags=label)
    ctx.on_cleanup(_undo_later(
        lambda: ca.delete_repository(domain=domain, repository=repo), "ResourceNotFoundException"))

    refused = _refusal(lambda: raw.put_package_origin_configuration(
        domain=domain, repository=repo, restrictions={"publish": "BLOCK"}, **_TARGET
    ))
    assert refused == ("ValidationException", (
        "1 validation error detected: Value null at 'restrictions.upstream' failed to satisfy "
        "constraint: Member must not be null"
    )), f"restrictions without upstream gave {refused!r}"

    absent = _refusal(lambda: ca.describe_package(domain=domain, repository=repo, **_TARGET))
    assert absent == (
        "ResourceNotFoundException",
        f"Package not found in repository. Package = {{format=generic, name={_TARGET['package']}}}",
    ), f"after the refused call the package described as {absent!r}"

    both = {"publish": "BLOCK", "upstream": "ALLOW"}
    raw.put_package_origin_configuration(
        domain=domain, repository=repo, restrictions=both, **_TARGET
    )
    stored = ca.describe_package(domain=domain, repository=repo, **_TARGET)["package"]
    assert stored["originConfiguration"]["restrictions"] == both, (
        f"the complete configuration stored {stored['originConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
