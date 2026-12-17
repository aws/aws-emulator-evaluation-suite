"""create-repository-with-a-system-tag-key-rejected-and-not-created."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-with-a-system-tag-key-rejected-and-not-created"
GROUP = "repository-tagging"
SERVICES = ["ecr-public"]

_INVALID_TAGS = "Tag parameters are invalid"


def _public_client(ctx):
    """ECR Public serves its API from us-east-1 only."""
    return ctx.client("ecr-public", region="us-east-1")


def _refused(call):
    """Return (code, message) of the error ``call`` raises; a success is an AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _remove(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRepository whose tags include an aws: key is refused and rolled back: no repository of
    that name exists, and the same name with ordinary tags then creates and carries exactly them.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/public/ecr-public-using-tags.html
    """
    ecr = _public_client(ctx)
    name = ctx.unique_name("sim2real-sysrollback-").lower()
    # Registered first: removes a repository a target creates despite the refused tag.
    ctx.on_cleanup(lambda: _remove(ecr, name))

    bad_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "aws:origin", "Value": "x"}]
    got = _refused(lambda: ecr.create_repository(repositoryName=name, tags=bad_tags))
    assert got == ("InvalidTagParameterException", _INVALID_TAGS), (
        f"CreateRepository with an aws: tag key answered {got!r}"
    )

    absent = _refused(lambda: ecr.describe_repositories(repositoryNames=[name]))
    assert absent == (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    ), f"DescribeRepositories after the refused create answered {absent!r}"

    good_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "origin", "Value": "x"}]
    made = ecr.create_repository(repositoryName=name, tags=good_tags)["repository"]
    assert made["repositoryName"] == name, f"the control create returned name {made['repositoryName']!r}"
    expected_arn = f"arn:aws:ecr-public::{ctx.account}:repository/{name}"
    assert made["repositoryArn"] == expected_arn, (
        f"the control create returned an ARN of shape {made['repositoryArn'].split(':')[:3]!r}, "
        "not arn:aws:ecr-public::<account>:repository/<name>"
    )
    listed = ecr.list_tags_for_resource(resourceArn=made["repositoryArn"])["tags"]
    pairs = sorted((t["Key"], t["Value"]) for t in listed)
    assert pairs == [("origin", "x"), ("sim2real", CHECK)], f"the control repository carries {pairs!r}"

    found = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryArn"] for r in found] == [made["repositoryArn"]], (
        f"DescribeRepositories found {len(found)} record(s) for the control name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
