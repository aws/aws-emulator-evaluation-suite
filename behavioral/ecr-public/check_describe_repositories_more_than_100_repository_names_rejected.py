"""describe-repositories-more-than-100-repository-names-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-repositories-more-than-100-repository-names-rejected"
GROUP = "repository-lifecycle"
SERVICES = ["ecr-public"]

NAMES_MAX = 100
TOO_MANY = (
    "Invalid parameter at 'RepositoryNameList' failed to satisfy constraint: "
    f"'Must have length less than or equal to {NAMES_MAX}'"
)


def _drop_repository(ecr, name):
    """Force-delete one public repository; only its own not-found code means it is already gone."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _refusal(call):
    """Run a call that must be refused and return its (code, message); a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeRepositories takes at most 100 repositoryNames, a repeated name counting each time.

    At 100 copies of one name it answers one record per copy; at 101 it refuses the request.
    Reference: https://docs.aws.amazon.com/AmazonECRPublic/latest/APIReference/API_DescribeRepositories.html
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-names-cap-")
    repo = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(lambda n=name: _drop_repository(ecr, n))

    at_cap = ecr.describe_repositories(repositoryNames=[name] * NAMES_MAX)["repositories"]
    arns = {r["repositoryArn"] for r in at_cap}
    assert len(at_cap) == NAMES_MAX, (
        f"{NAMES_MAX} copies of one name should return {NAMES_MAX} records, got {len(at_cap)}"
    )
    assert arns == {repo["repositoryArn"]}, f"every record should be the created repository, got {len(arns)} distinct ARNs"

    got = _refusal(lambda: ecr.describe_repositories(repositoryNames=[name] * (NAMES_MAX + 1)))
    assert got == ("InvalidParameterException", TOO_MANY), (
        f"{NAMES_MAX + 1} names: want InvalidParameterException {TOO_MANY!r}, got {got!r}"
    )

    once = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryArn"] for r in once] == [repo["repositoryArn"]], (
        f"after the refusal the repository should still describe once, got {len(once)} records"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
