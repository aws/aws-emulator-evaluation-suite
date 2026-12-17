"""tag-resource-key-over-128-characters-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-key-over-128-characters-rejected"
GROUP = "tag-bounds"
SERVICES = ["ecr"]

_KEY_MAX = 128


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


def _tag_map(ecr, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """TagResource on a live repository stores a 128-character tag key and refuses a 129-character
    one, leaving the repository's tags exactly as they were before the refused call.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_Tag.html
    """
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-tagk-").lower()
    arn = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]["repositoryArn"]
    ctx.on_cleanup(lambda n=name: _drop_repository(ecr, n))
    assert re.fullmatch(
        rf"arn:[^:]+:ecr:{re.escape(ctx.region)}:{ctx.account}:repository/{re.escape(name)}", arn
    ), f"the created repository's ARN has an unexpected shape: {len(arn)} characters"

    key_ok = ("k9876543210" * 12)[:_KEY_MAX]
    key_long = key_ok + "z"

    ecr.tag_resource(resourceArn=arn, tags=[{"Key": key_ok, "Value": "at-limit"}])
    before = _tag_map(ecr, arn)
    assert before == {"sim2real": CHECK, key_ok: "at-limit"}, (
        f"after tagging with a {_KEY_MAX}-character key the repository holds keys of lengths "
        f"{sorted(len(k) for k in before)!r}"
    )

    got = _refusal(lambda: ecr.tag_resource(
        resourceArn=arn, tags=[{"Key": key_long, "Value": "past-limit"}, {"Key": "peer", "Value": "p"}]
    ))
    assert got == ("InvalidTagParameterException", "Tag parameters are invalid"), (
        f"a {_KEY_MAX + 1}-character tag key answered code {got[0]!r}, message {got[1]!r}"
    )

    after = _tag_map(ecr, arn)
    assert after == before, (
        f"the refused TagResource changed the tags: key lengths {sorted(len(k) for k in after)!r}, "
        f"values {sorted(after.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
