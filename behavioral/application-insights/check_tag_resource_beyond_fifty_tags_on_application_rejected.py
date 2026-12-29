"""tag-resource-beyond-fifty-tags-on-application-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-beyond-fifty-tags-on-application-rejected"
GROUP = "tagging"
SERVICES = ["application-insights"]

TAG_LIMIT = 50
TOO_MANY = (
    "The number of the provided tags is beyond the limit, or the number of total tags you are "
    "trying to attach to the specified resource is beyond the limit."
)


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


def _delete_app_and_wait(ai, group: str, budget_s: float) -> None:
    """Delete the application; return once DescribeApplication reports it missing."""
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
            raise AssertionError(f"application on {group!r} survived {budget_s}s after delete")
        time.sleep(2)


def _tags_when(ai, arn: str, cond, budget_s: float) -> dict:
    """The tag dict of ``arn`` once ``cond`` holds for it."""
    deadline = time.monotonic() + budget_s
    while True:
        now = {t["Key"]: t["Value"] for t in ai.list_tags_for_resource(ResourceARN=arn)["Tags"]}
        if cond(now):
            return now
        if time.monotonic() > deadline:
            raise AssertionError(f"tags did not converge: {len(now)} key(s), {sorted(now)[:5]!r}...")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An application holds at most 50 tags: a new key past that is refused with
    TooManyTagsException, while overwriting a held key succeeds and freeing one admits the key.

    Reference: https://docs.aws.amazon.com/cloudwatch/latest/APIReference/API_TagResource.html
    """
    rg = ctx.client("resource-groups")
    ai = ctx.client("application-insights")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    wait_s = max(20.0, min(120.0, left / 5))

    group = ctx.unique_name("sim2real-ai-tcap-")
    reply = rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps(
                {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": group, "Values": ["yes"]}],
                }
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(GroupName=group), "NotFoundException"))
    partition = reply["Group"]["GroupArn"].split(":")[1]

    ai.create_application(
        ResourceGroupName=group,
        AutoConfigEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: _delete_app_and_wait(ai, group, wait_s), "ResourceNotFoundException")
    )
    arn = (
        f"arn:{partition}:applicationinsights:{ctx.region}:{ctx.account}"
        f":application/resource-group/{group}"
    )

    filler = [{"Key": f"slot-{i:02d}", "Value": "a"} for i in range(TAG_LIMIT - 1)]
    ai.tag_resource(ResourceARN=arn, Tags=filler)
    full = _tags_when(ai, arn, lambda t: len(t) == TAG_LIMIT, wait_s)
    assert set(full) == {"sim2real"} | {t["Key"] for t in filler}, (
        f"after filling, the application holds {len(full)} unexpected key set"
    )

    extra = [{"Key": "one-more", "Value": "a"}]
    got = _refusal(lambda: ai.tag_resource(ResourceARN=arn, Tags=extra))
    assert got == ("TooManyTagsException", TOO_MANY), (
        f"a 51st key on an application holding {TAG_LIMIT} answered {got!r}"
    )

    ai.tag_resource(ResourceARN=arn, Tags=[{"Key": "slot-00", "Value": "b"}])
    after_overwrite = _tags_when(ai, arn, lambda t: t.get("slot-00") == "b", wait_s)
    assert len(after_overwrite) == TAG_LIMIT and "one-more" not in after_overwrite, (
        f"after the refusal and an overwrite: {len(after_overwrite)} key(s), "
        f"one-more present={'one-more' in after_overwrite}"
    )

    ai.untag_resource(ResourceARN=arn, TagKeys=["slot-01"])
    _tags_when(ai, arn, lambda t: "slot-01" not in t, wait_s)
    ai.tag_resource(ResourceARN=arn, Tags=extra)
    final = _tags_when(ai, arn, lambda t: "one-more" in t, wait_s)
    assert len(final) == TAG_LIMIT and "slot-01" not in final, (
        f"once a key was freed the same request left {len(final)} key(s), "
        f"slot-01 present={'slot-01' in final}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
