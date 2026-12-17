"""create-repository-description-and-upstream-order-read-back."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-description-and-upstream-order-read-back"
GROUP = "repository-configuration"
SERVICES = ["codeartifact"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_DESCRIPTION = "Staging feed — résumé builds, priority: second-tier then first-tier"


def _delete_settled(undo) -> None:
    """Run a delete, waiting out the ConflictException a just-removed upstream link still causes.

    Not-found means already gone; any other error, or a conflict that outlasts the bounded
    retries, raises.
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


def _listed(ca, domain: str, name: str) -> dict:
    """The ListRepositoriesInDomain summary for ``name``, polled until it appears."""
    deadline = time.monotonic() + 60
    while True:
        pages = ca.get_paginator("list_repositories_in_domain").paginate(domain=domain)
        found = [r for page in pages for r in page["repositories"] if r["name"] == name]
        if found:
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {name!r} never appeared in its domain's listing")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A repository keeps the description, domain owner and upstream priority order it was created
    with: DescribeRepository and the domain listing return them unchanged, in the given order.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-rd-").lower()
    first_tier = ctx.unique_name("sim2real-tier1-")
    second_tier = ctx.unique_name("sim2real-tier2-")
    staging = ctx.unique_name("sim2real-staging-")

    ca.create_domain(domain=domain, tags=_TAG)
    ctx.on_cleanup(lambda: _delete_settled(lambda: ca.delete_domain(domain=domain)))

    for name in (first_tier, second_tier):
        ca.create_repository(domain=domain, repository=name, tags=_TAG)
        ctx.on_cleanup(
            lambda n=name: _delete_settled(lambda: ca.delete_repository(domain=domain, repository=n))
        )

    # Priority deliberately opposite to creation order, so a target that sorts by age is caught.
    wanted = [second_tier, first_tier]
    created = ca.create_repository(
        domain=domain,
        domainOwner=ctx.account,
        repository=staging,
        description=_DESCRIPTION,
        upstreams=[{"repositoryName": n} for n in wanted],
        tags=_TAG,
    )["repository"]
    ctx.on_cleanup(
        lambda: _delete_settled(lambda: ca.delete_repository(domain=domain, repository=staging))
    )

    got = ca.describe_repository(domain=domain, domainOwner=ctx.account, repository=staging)[
        "repository"
    ]
    assert got["name"] == staging, f"DescribeRepository name was {got['name']!r}, expected {staging!r}"
    assert got["domainName"] == domain, f"domainName was {got['domainName']!r}, expected {domain!r}"
    assert got["domainOwner"] == ctx.account, (
        f"domainOwner was {got['domainOwner']!r}, expected the caller's account"
    )
    assert got["administratorAccount"] == ctx.account, (
        f"administratorAccount was {got['administratorAccount']!r}, expected the caller's account"
    )
    assert got.get("description") == _DESCRIPTION, (
        f"description read back as {got.get('description')!r}, expected {_DESCRIPTION!r}"
    )
    order = [u["repositoryName"] for u in got["upstreams"]]
    assert order == wanted, f"upstreams read back as {order!r}, expected the given order {wanted!r}"
    assert got["externalConnections"] == [], (
        f"a repository created without one lists external connections {got['externalConnections']!r}"
    )
    assert got["arn"] == created["arn"], (
        f"DescribeRepository arn {got['arn']!r} differs from CreateRepository's {created['arn']!r}"
    )
    expected_arn = f"arn:aws:codeartifact:{ctx.region}:{ctx.account}:repository/{domain}/{staging}"
    assert got["arn"] == expected_arn, f"repository arn was {got['arn']!r}, expected {expected_arn!r}"

    summary = _listed(ca, domain, staging)
    assert summary.get("description") == _DESCRIPTION, (
        f"the domain listing shows description {summary.get('description')!r}, "
        f"expected {_DESCRIPTION!r}"
    )
    assert summary["arn"] == got["arn"], (
        f"the domain listing arn {summary['arn']!r} differs from DescribeRepository's {got['arn']!r}"
    )
    assert summary["domainOwner"] == ctx.account, (
        f"the domain listing domainOwner was {summary['domainOwner']!r}, expected the caller's account"
    )

    # The relation is one-way: naming a repository as an upstream gives it no upstreams of its own.
    for name in wanted:
        up = ca.describe_repository(domain=domain, repository=name)["repository"]
        assert up["upstreams"] == [], (
            f"upstream repository {name!r} gained upstreams {up['upstreams']!r}"
        )
        assert "description" not in up, (
            f"a repository created without a description reads back {up['description']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
