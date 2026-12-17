"""two-repository-upstream-cycle-accepted-while-self-upstream-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "two-repository-upstream-cycle-accepted-while-self-upstream-rejected"
GROUP = "repository-configuration"
SERVICES = ["codeartifact"]

_TAG = [{"key": "sim2real", "value": CHECK}]


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_settled(undo) -> None:
    """Run a delete, waiting out the ConflictException a just-removed upstream link still causes.

    Not-found means already gone; any other error, or a conflict past the bounded retries, raises.
    """
    for attempt in range(8):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))


def _unlink(ca, domain: str, repo: str) -> None:
    """Drop every upstream of ``repo``; a repository already gone needs nothing."""
    try:
        ca.update_repository(domain=domain, repository=repo, upstreams=[])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _upstreams(ca, domain: str, repo: str) -> list:
    return [u["repositoryName"] for u in
            ca.describe_repository(domain=domain, repository=repo)["repository"]["upstreams"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A repository naming itself as its upstream is refused and keeps its upstreams, while two
    repositories may name each other: the update closing that cycle is kept on both sides.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-cy-").lower()
    alpha = ctx.unique_name("sim2real-alpha-")
    beta = ctx.unique_name("sim2real-beta-")

    ca.create_domain(domain=domain, tags=_TAG)
    ctx.on_cleanup(lambda: _delete_settled(lambda: ca.delete_domain(domain=domain)))

    ca.create_repository(domain=domain, repository=beta, tags=_TAG)
    ctx.on_cleanup(
        lambda: _delete_settled(lambda: ca.delete_repository(domain=domain, repository=beta))
    )
    ca.create_repository(
        domain=domain, repository=alpha, upstreams=[{"repositoryName": beta}], tags=_TAG
    )
    ctx.on_cleanup(
        lambda: _delete_settled(lambda: ca.delete_repository(domain=domain, repository=alpha))
    )
    # Both links are dropped before either repository is deleted, so neither delete is blocked.
    ctx.on_cleanup(lambda: _unlink(ca, domain, alpha))
    ctx.on_cleanup(lambda: _unlink(ca, domain, beta))

    refused = _refusal(
        lambda: ca.update_repository(
            domain=domain, repository=alpha, upstreams=[{"repositoryName": alpha}]
        )
    )
    expected = (
        "ValidationException",
        f"Illegal attempt to set a repository as its own upstream. Upstream={alpha}, "
        f"repository={alpha}.",
    )
    assert refused == expected, f"naming a repository as its own upstream gave {refused!r}"
    kept = _upstreams(ca, domain, alpha)
    assert kept == [beta], f"after the refused self-reference the repository lists {kept!r}"

    closed = ca.update_repository(
        domain=domain, repository=beta, upstreams=[{"repositoryName": alpha}]
    )["repository"]
    echoed = [u["repositoryName"] for u in closed["upstreams"]]
    assert echoed == [alpha], f"UpdateRepository closing the cycle returned upstreams {echoed!r}"

    beta_reads = _upstreams(ca, domain, beta)
    assert beta_reads == [alpha], f"DescribeRepository shows the second repository with {beta_reads!r}"
    alpha_reads = _upstreams(ca, domain, alpha)
    assert alpha_reads == [beta], (
        f"closing the cycle changed the first repository's upstreams to {alpha_reads!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
