"""associate-repositories-same-type-pair-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-repositories-same-type-pair-rejected"
GROUP = "repository-association"
SERVICES = ["ecr-public"]

_TYPE_RULE = (
    "Invalid parameter at 'repositoryType' failed to satisfy constraint: 'one repository must be "
    "FREE and the other PREMIUM. Choose one FREE repository and one PREMIUM repository, then retry.'"
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_repository(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _missing(name, account):
    return (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{account}'",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateRepositories refuses a FREE/FREE or PREMIUM/PREMIUM pair before any lookup, while the
    FREE/PREMIUM neighbour fails only on existence; DisassociateRepositories refuses FREE/FREE on the
    same rule, and both free repositories still read back after every refusal.
    """
    ecr = ctx.client("ecr-public")
    first = ctx.unique_name("sim2real-assoc-one-")
    second = ctx.unique_name("sim2real-assoc-two-")
    for name in (first, second):
        ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(lambda n=name: _drop_repository(ecr, n))

    both_free = _refusal(lambda: ecr.associate_repositories(
        repositoryName=first, repositoryType="FREE",
        associatedRepositoryName=second, associatedRepositoryType="FREE"))
    assert both_free == ("InvalidParameterException", _TYPE_RULE), (
        f"associating two FREE repositories answered {both_free!r}"
    )

    both_premium = _refusal(lambda: ecr.associate_repositories(
        repositoryName=first, repositoryType="PREMIUM",
        associatedRepositoryName=second, associatedRepositoryType="PREMIUM"))
    assert both_premium == ("InvalidParameterException", _TYPE_RULE), (
        f"a PREMIUM/PREMIUM pair, neither of which exists as premium, answered {both_premium!r}"
    )

    # The legal type pair on the same names gets past the type rule; no premium repository
    # by the second name exists, so the refusal moves to existence and names it.
    neighbour = _refusal(lambda: ecr.associate_repositories(
        repositoryName=first, repositoryType="FREE",
        associatedRepositoryName=second, associatedRepositoryType="PREMIUM"))
    assert neighbour == _missing(second, ctx.account), (
        f"the FREE/PREMIUM neighbour answered {neighbour!r}, expected the premium name not found"
    )

    unpaired = _refusal(lambda: ecr.disassociate_repositories(
        repositoryName=first, repositoryType="FREE",
        associatedRepositoryName=second, associatedRepositoryType="FREE"))
    assert unpaired == ("InvalidParameterException", _TYPE_RULE), (
        f"DisassociateRepositories of a FREE/FREE pair answered {unpaired!r}"
    )

    listed = ecr.describe_repositories(repositoryNames=[first, second])["repositories"]
    names = sorted(r["repositoryName"] for r in listed)
    assert names == sorted([first, second]), (
        f"after the refusals DescribeRepositories returned {len(names)} of the 2 free repositories"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
