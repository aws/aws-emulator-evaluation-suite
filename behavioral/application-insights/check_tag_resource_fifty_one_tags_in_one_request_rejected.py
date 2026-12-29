"""tag-resource-fifty-one-tags-in-one-request-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-fifty-one-tags-in-one-request-rejected"
GROUP = "tagging"
SERVICES = ["application-insights"]

PER_REQUEST = 50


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


def _app_gone(ai, group: str, budget_s: float) -> None:
    """DeleteApplication, then poll DescribeApplication to its not-found answer."""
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
            raise AssertionError(f"application on {group!r} not gone {budget_s}s after delete")
        time.sleep(2)


def _key_set(ai, arn: str, ready, budget_s: float) -> set:
    """The tag keys on ``arn`` once ``ready(keys)`` is true."""
    deadline = time.monotonic() + budget_s
    while True:
        keys = {t["Key"] for t in ai.list_tags_for_resource(ResourceARN=arn)["Tags"]}
        if ready(keys):
            return keys
        if time.monotonic() > deadline:
            raise AssertionError(f"tag keys never settled; last read held {len(keys)}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One TagResource request naming 51 tags for an untagged application is refused with a
    ValidationException and attaches none of them; the same request with 50 tags attaches all.

    Reference: https://docs.aws.amazon.com/cloudwatch/latest/APIReference/API_TagResource.html
    """
    rg = ctx.client("resource-groups")
    ai = ctx.client("application-insights")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    wait_s = max(20.0, min(120.0, left / 4))

    group = ctx.unique_name("sim2real-ai-tbat-")
    resp = rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps(
                {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": group, "Values": ["on"]}],
                }
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(GroupName=group), "NotFoundException"))
    partition = resp["Group"]["GroupArn"].split(":")[1]

    # Created untagged, so a request's own count is the only thing that can pass the limit.
    ai.create_application(ResourceGroupName=group, AutoConfigEnabled=False)
    ctx.on_cleanup(_teardown(lambda: _app_gone(ai, group, wait_s), "ResourceNotFoundException"))
    arn = (
        f"arn:{partition}:applicationinsights:{ctx.region}:{ctx.account}"
        f":application/resource-group/{group}"
    )

    batch = [{"Key": f"label-{i:02d}", "Value": "z"} for i in range(PER_REQUEST + 1)]
    got = _refusal(lambda: ai.tag_resource(ResourceARN=arn, Tags=batch))
    assert got == (
        "ValidationException",
        "The number of the provided tags is beyond the limit, or the number of total tags you are "
        "trying to attach to the specified resource is beyond the limit.",
    ), f"one request of {len(batch)} tags answered {got!r}"

    untouched = ai.list_tags_for_resource(ResourceARN=arn)["Tags"]
    assert untouched == [], f"the refused request attached {len(untouched)} tag(s)"

    ai.tag_resource(ResourceARN=arn, Tags=batch[:PER_REQUEST])
    keys = _key_set(ai, arn, lambda k: len(k) >= PER_REQUEST, wait_s)
    assert keys == {t["Key"] for t in batch[:PER_REQUEST]}, (
        f"after the accepted request of {PER_REQUEST} the application holds {len(keys)} key(s); "
        f"the 51st present={batch[-1]['Key'] in keys}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
