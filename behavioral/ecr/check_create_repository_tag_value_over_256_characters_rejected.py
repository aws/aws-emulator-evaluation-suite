"""create-repository-tag-value-over-256-characters-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-tag-value-over-256-characters-rejected"
GROUP = "tag-bounds"
SERVICES = ["ecr"]

_LIMIT = 256


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_repository(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateRepository keeps a tag value of exactly 256 characters and refuses one of 257,
    creating no repository for the refused request.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_CreateRepository.html
    """
    ecr = ctx.client("ecr")
    at_limit = ctx.unique_name("sim2real-tagv-ok-").lower()
    past_limit = ctx.unique_name("sim2real-tagv-long-").lower()
    value_ok = ("v0123456789" * 30)[:_LIMIT]
    value_long = value_ok + "x"

    kept = ecr.create_repository(
        repositoryName=at_limit,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "bound", "Value": value_ok}],
    )["repository"]
    ctx.on_cleanup(lambda n=at_limit: _drop_repository(ecr, n))
    assert re.fullmatch(
        rf"arn:[^:]+:ecr:{re.escape(ctx.region)}:{ctx.account}:repository/{re.escape(at_limit)}",
        kept["repositoryArn"],
    ), f"the created repository's ARN has an unexpected shape: {len(kept['repositoryArn'])} characters"
    listed = ecr.list_tags_for_resource(resourceArn=kept["repositoryArn"])["tags"]
    stored = {t["Key"]: t["Value"] for t in listed}
    assert stored.get("bound") == value_ok, (
        f"a {_LIMIT}-character tag value came back as {len(stored.get('bound') or '')} characters: "
        f"{stored.get('bound')!r}"
    )

    # Registered first so a wrongly accepted create is still deleted.
    ctx.on_cleanup(lambda n=past_limit: _drop_repository(ecr, n))
    got = _refusal(lambda: ecr.create_repository(
        repositoryName=past_limit,
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "bound", "Value": value_long}],
    ))
    assert got == ("InvalidTagParameterException", "Tag parameters are invalid"), (
        f"a {_LIMIT + 1}-character tag value answered code {got[0]!r}, message {got[1]!r}"
    )

    absent = _refusal(lambda: ecr.describe_repositories(repositoryNames=[past_limit]))
    assert absent == (
        "RepositoryNotFoundException",
        f"The repository with name '{past_limit}' does not exist in the registry with id "
        f"'{ctx.account}'",
    ), f"after the refused create, describe answered code {absent[0]!r}, message {absent[1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
