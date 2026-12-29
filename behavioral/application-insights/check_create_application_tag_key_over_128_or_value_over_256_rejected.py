"""create-application-tag-key-over-128-or-value-over-256-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-tag-key-over-128-or-value-over-256-rejected"
GROUP = "tagging"
SERVICES = ["application-insights"]

KEY_MAX = 128
VALUE_MAX = 256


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
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _remove_application(ai, group: str, budget_s: float) -> None:
    """Delete the application and wait until a describe no longer finds it."""
    ai.delete_application(ResourceGroupName=group)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ai.describe_application(ResourceGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"application on {group!r} still described after {budget_s}s")
        time.sleep(2)


def _tags_until(ai, arn: str, predicate, budget_s: float) -> dict:
    """The application's tags as a dict, read until ``predicate`` holds."""
    deadline = time.monotonic() + budget_s
    while True:
        current = {t["Key"]: t["Value"] for t in ai.list_tags_for_resource(ResourceARN=arn)["Tags"]}
        if predicate(current):
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"tags never reached the expected state; last read {current!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApplication refuses a tag key over 128 or a value over 256 characters with a
    ValidationException and creates no application; keys and values at the bounds are stored.

    Reference: https://docs.aws.amazon.com/cloudwatch/latest/APIReference/API_Tag.html
    """
    rg = ctx.client("resource-groups")
    ai = ctx.client("application-insights")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    wait_s = max(20.0, min(120.0, left / 4))

    group = ctx.unique_name("sim2real-ai-tagb-")
    created = rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps(
                {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": group, "Values": ["member"]}],
                }
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(GroupName=group), "NotFoundException"))
    partition = created["Group"]["GroupArn"].split(":")[1]
    app_arn = (
        f"arn:{partition}:applicationinsights:{ctx.region}:{ctx.account}"
        f":application/resource-group/{group}"
    )
    # Registered before any create: a refused create that wrongly succeeds is still removed.
    ctx.on_cleanup(
        _teardown(lambda: _remove_application(ai, group, wait_s), "ResourceNotFoundException")
    )

    long_key = "k" * (KEY_MAX + 1)
    got = _refusal(
        lambda: ai.create_application(
            ResourceGroupName=group,
            AutoConfigEnabled=False,
            Tags=[{"Key": long_key, "Value": "owner"}],
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'tags.1.member.key' failed to satisfy constraint: "
        f"Member must have length less than or equal to {KEY_MAX}",
    ), f"a {KEY_MAX + 1}-character tag key answered {got!r}"

    long_value = "v" * (VALUE_MAX + 1)
    got = _refusal(
        lambda: ai.create_application(
            ResourceGroupName=group,
            AutoConfigEnabled=False,
            Tags=[{"Key": "owner", "Value": long_value}],
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'tags.1.member.value' failed to satisfy constraint: "
        f"Member must have length less than or equal to {VALUE_MAX}",
    ), f"a {VALUE_MAX + 1}-character tag value answered {got!r}"

    absent = _refusal(lambda: ai.describe_application(ResourceGroupName=group))
    assert absent == ("ResourceNotFoundException", "Application does not exist"), (
        f"after two refused creates, DescribeApplication answered {absent!r}"
    )

    edge_key = "k" * KEY_MAX
    edge_value = "v" * VALUE_MAX
    info = ai.create_application(
        ResourceGroupName=group,
        AutoConfigEnabled=False,
        Tags=[{"Key": edge_key, "Value": edge_value}, {"Key": "sim2real", "Value": CHECK}],
    )["ApplicationInfo"]
    assert info["ResourceGroupName"] == group, (
        f"CreateApplication answered for resource group {info.get('ResourceGroupName')!r}"
    )

    stored = _tags_until(ai, app_arn, lambda t: edge_key in t, wait_s)
    assert stored == {edge_key: edge_value, "sim2real": CHECK}, (
        f"tags at the length bounds were stored as {sorted((k[:8], len(k), len(v)) for k, v in stored.items())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
