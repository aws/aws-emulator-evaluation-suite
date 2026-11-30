"""create-activity-tag-key-of-129-chars-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-activity-tag-key-of-129-chars-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_KEY_LIMIT = 128


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted although it should be refused: {answer!r}")


def _teardown(undo, *gone_codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _activity_arn(ctx, name: str) -> str:
    return f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{name}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateActivity stores a tag whose key is exactly 128 characters, and refuses a 129-character
    key with ValidationException and its exact message, leaving no activity behind.
    """
    # Local validation off so the over-long key reaches the service rather than the SDK.
    sfn = ctx.client("stepfunctions", config=Config(parameter_validation=False))

    edge_key = "k" * _KEY_LIMIT
    kept_name = ctx.unique_name("sim2real-actkey-ok-")
    kept_arn = sfn.create_activity(
        name=kept_name,
        tags=[{"key": edge_key, "value": "edge"}, {"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda a=kept_arn: sfn.delete_activity(activityArn=a), "ActivityDoesNotExist"))
    stored = {t["key"]: t["value"] for t in sfn.list_tags_for_resource(resourceArn=kept_arn)["tags"]}
    assert stored.get(edge_key) == "edge", (
        f"the 128-character key was not stored with its value; stored keys have lengths "
        f"{sorted(len(k) for k in stored)!r}"
    )

    over_key = "k" * (_KEY_LIMIT + 1)
    refused_name = ctx.unique_name("sim2real-actkey-no-")
    refused_arn = _activity_arn(ctx, refused_name)
    ctx.on_cleanup(_teardown(lambda a=refused_arn: sfn.delete_activity(activityArn=a), "ActivityDoesNotExist"))
    got = _refusal(
        lambda: sfn.create_activity(
            name=refused_name,
            tags=[{"key": over_key, "value": "over"}, {"key": "sim2real", "value": CHECK}],
        )
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over_key}' at 'tags.1.member.key' failed to satisfy "
        "constraint: "
        f"Member must have length less than or equal to {_KEY_LIMIT}",
    ), f"a 129-character tag key was answered with {got!r}"

    missing = _refusal(lambda: sfn.describe_activity(activityArn=refused_arn))
    assert missing == ("ActivityDoesNotExist", f"Activity Does Not Exist: '{refused_arn}'"), (
        f"after the refused create, DescribeActivity answered {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
