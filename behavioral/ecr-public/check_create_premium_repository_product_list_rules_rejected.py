"""create-premium-repository-product-list-rules-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-premium-repository-product-list-rules-rejected"
GROUP = "premium-repository-create"
SERVICES = ["ecr-public"]

_DUPLICATES = (
    "Invalid parameter at 'marketplaceProducts' failed to satisfy constraint: 'must not contain "
    "duplicates. Remove the duplicate product IDs and retry.'"
)
_TOO_MANY = (
    "Invalid parameter at 'marketplaceProducts' failed to satisfy constraint: 'Member must have "
    "length less than or equal to 5'"
)
_LONG_DESCRIPTION = (
    "Invalid parameter at 'catalogData.description' failed to satisfy constraint: 'Member must "
    "have length less than or equal to 1024'"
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


def _drop_premium(ecr, name):
    try:
        ecr.delete_premium_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePremiumRepository refuses a product list that repeats an ID and one of six distinct IDs
    on its length, while five distinct IDs pass the length rule and only an over-long description
    is refused; no premium repository appears and a free namesake is untouched.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-premcreate-")
    free = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(lambda: _drop_repository(ecr, name))
    # A refused create leaves nothing; this removes a premium repository a target wrongly creates.
    ctx.on_cleanup(lambda: _drop_premium(ecr, name))
    tag = [{"Key": "sim2real", "Value": CHECK}]

    repeated = ["prod-alpha", "prod-bravo", "prod-charlie", "prod-delta", "prod-alpha"]
    dup = _refusal(lambda: ecr.create_premium_repository(
        repositoryName=name, marketplaceProducts=repeated, tags=tag))
    assert dup == ("InvalidParameterException", _DUPLICATES), (
        f"five product IDs with one repeated answered {dup!r}"
    )

    pair = _refusal(lambda: ecr.create_premium_repository(
        repositoryName=name, marketplaceProducts=["prod-alpha", "prod-alpha"], tags=tag))
    assert pair == ("InvalidParameterException", _DUPLICATES), (
        f"the same product ID twice answered {pair!r}"
    )

    six = [f"prod-item{i}" for i in range(6)]
    over = _refusal(lambda: ecr.create_premium_repository(
        repositoryName=name, marketplaceProducts=six, tags=tag))
    assert over == ("InvalidParameterException", _TOO_MANY), (
        f"six distinct product IDs answered {over!r}"
    )

    # Five distinct IDs sit at the limit: the only rule this request breaks is the description's.
    five = [f"prod-item{i}" for i in range(5)]
    at_limit = _refusal(lambda: ecr.create_premium_repository(
        repositoryName=name, marketplaceProducts=five, catalogData={"description": "d" * 1025},
        tags=tag))
    assert at_limit == ("InvalidParameterException", _LONG_DESCRIPTION), (
        f"five distinct product IDs with a 1025-character description answered {at_limit!r}"
    )

    absent = _refusal(lambda: ecr.describe_premium_repositories(repositoryNames=[name]))
    assert absent == (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    ), f"DescribePremiumRepositories after the refused creates answered {absent!r}"

    still = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryArn"] for r in still] == [free["repositoryArn"]], (
        f"the free namesake read back as {len(still)} record(s) with a changed ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
