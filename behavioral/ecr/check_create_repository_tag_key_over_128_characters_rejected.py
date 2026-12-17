"""create-repository-tag-key-over-128-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-tag-key-over-128-characters-rejected"
GROUP = "tagging"
SERVICES = ["ecr"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _tag_map(ecr, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A repository tag key may be 128 characters: one of 129 makes CreateRepository create
    nothing and TagResource add nothing, while 128 is stored and listed exactly.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_Tag.html
    """
    ecr = ctx.client("ecr")
    at_limit = "q" * 127 + "Z"
    past_limit = "w" * 128 + "Y"

    refused_name = ctx.unique_name("sim2real-tagkey-no-")
    # Registered first so a create that is wrongly accepted is still deleted.
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=refused_name, force=True),
        "RepositoryNotFoundException"))
    refused = _refusal(lambda: ecr.create_repository(
        repositoryName=refused_name,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": past_limit, "Value": "over"}]))
    assert refused == ("InvalidTagParameterException", "Tag parameters are invalid"), (
        f"a 129-character tag key on CreateRepository was answered {refused!r}"
    )
    missing = _refusal(lambda: ecr.describe_repositories(repositoryNames=[refused_name]))
    assert missing == (
        "RepositoryNotFoundException",
        f"The repository with name '{refused_name}' does not exist in the registry with id "
        f"'{ctx.account}'",
    ), f"after the refused create, DescribeRepositories answered {missing!r}"

    kept_name = ctx.unique_name("sim2real-tagkey-ok-")
    repo = ecr.create_repository(
        repositoryName=kept_name,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": at_limit, "Value": "edge"}],
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=kept_name, force=True),
        "RepositoryNotFoundException"))
    assert repo["repositoryName"] == kept_name, f"created {repo['repositoryName']!r}"
    listed = _tag_map(ecr, repo["repositoryArn"])
    assert listed == {"sim2real": CHECK, at_limit: "edge"}, (
        f"tags listed after the 128-character create were {sorted(map(len, listed))!r} key lengths"
    )

    retag = _refusal(lambda: ecr.tag_resource(
        resourceArn=repo["repositoryArn"], tags=[{"Key": past_limit, "Value": "late"}]))
    assert retag == ("InvalidTagParameterException", "Tag parameters are invalid"), (
        f"a 129-character tag key on TagResource was answered {retag!r}"
    )
    unchanged = _tag_map(ecr, repo["repositoryArn"])
    assert unchanged == listed, (
        f"the refused TagResource changed the tags: {len(unchanged)} keys, values "
        f"{sorted(unchanged.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
