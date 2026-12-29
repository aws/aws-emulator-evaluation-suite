"""tag-resource-value-over-256-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-value-over-256-rejected"
GROUP = "tagging"
SERVICES = ["application-insights"]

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


def _drop_application(ai, group: str, budget_s: float) -> None:
    """Delete the application, then read until it is gone."""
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
            raise AssertionError(f"application on {group!r} still present after {budget_s}s")
        time.sleep(2)


def _read_tags(ai, arn: str, done, budget_s: float) -> dict:
    """Tags of ``arn`` as a dict, polled until ``done(tags)`` is true."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = {t["Key"]: t["Value"] for t in ai.list_tags_for_resource(ResourceARN=arn)["Tags"]}
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"tag read never converged; last answer {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource stores tag values of 0 and 256 characters, and refuses a 257-character
    value with a ValidationException that leaves the application's tags unchanged.

    Reference: https://docs.aws.amazon.com/cloudwatch/latest/APIReference/API_TagResource.html
    """
    rg = ctx.client("resource-groups")
    ai = ctx.client("application-insights")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    wait_s = max(20.0, min(120.0, left / 4))

    group = ctx.unique_name("sim2real-ai-tval-")
    made = rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps(
                {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": group, "Values": ["in"]}],
                }
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(GroupName=group), "NotFoundException"))
    partition = made["Group"]["GroupArn"].split(":")[1]

    ai.create_application(
        ResourceGroupName=group,
        AutoConfigEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: _drop_application(ai, group, wait_s), "ResourceNotFoundException")
    )
    arn = (
        f"arn:{partition}:applicationinsights:{ctx.region}:{ctx.account}"
        f":application/resource-group/{group}"
    )

    got = _refusal(
        lambda: ai.tag_resource(
            ResourceARN=arn, Tags=[{"Key": "too-long", "Value": "x" * (VALUE_MAX + 1)}]
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'tags.1.member.value' failed to satisfy constraint: "
        f"Member must have length less than or equal to {VALUE_MAX}",
    ), f"a {VALUE_MAX + 1}-character value answered {got!r}"

    full = "x" * VALUE_MAX
    ai.tag_resource(
        ResourceARN=arn,
        Tags=[{"Key": "at-limit", "Value": full}, {"Key": "blank", "Value": ""}],
    )

    stored = _read_tags(ai, arn, lambda t: "at-limit" in t and "blank" in t, wait_s)
    assert stored.get("at-limit") == full, (
        f"the {VALUE_MAX}-character value came back with length {len(stored.get('at-limit', ''))}"
    )
    assert stored.get("blank") == "", f"the empty value came back as {stored.get('blank')!r}"
    assert "too-long" not in stored, (
        f"the refused tag key is attached: {sorted(stored)!r}"
    )
    assert set(stored) == {"sim2real", "at-limit", "blank"}, (
        f"application tags are {sorted(stored)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
