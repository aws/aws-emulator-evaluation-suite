"""tagging-api-tag-resources-schedule-group."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tagging-api-tag-resources-schedule-group"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "scheduler"]

_KEY = "sim2real-costcentre"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float = 120.0):
    """``read()`` until ``done(value)``; raises naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _scheduler_tags(sched, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in sched.list_tags_for_resource(ResourceArn=arn)["Tags"]}


def _tagged_by_value(rgt, value: str) -> dict:
    """ARN -> tags of every resource the Tagging API finds carrying ``_KEY`` = ``value``."""
    pages = rgt.get_paginator("get_resources").paginate(
        TagFilters=[{"Key": _KEY, "Values": [value]}], ResourceTypeFilters=["scheduler"]
    )
    return {
        m["ResourceARN"]: {t["Key"]: t["Value"] for t in m["Tags"]}
        for page in pages
        for m in page["ResourceTagMappingList"]
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tag written and removed through the Resource Groups Tagging API on a schedule group is
    the tag EventBridge Scheduler itself reports, and the Tagging API then finds the group by it.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    rgt = ctx.client("resourcegroupstaggingapi")
    sched = ctx.client("scheduler")
    value = ctx.unique_name("cc-")

    sg_name = ctx.unique_name("sim2real-xsvc-sg-")
    arn = sched.create_schedule_group(Name=sg_name, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "ScheduleGroupArn"
    ]
    ctx.on_cleanup(
        _teardown(lambda: sched.delete_schedule_group(Name=sg_name), "ResourceNotFoundException")
    )

    failed = rgt.tag_resources(ResourceARNList=[arn], Tags={_KEY: value})["FailedResourcesMap"]
    assert failed == {}, f"TagResources reported failures for the schedule group: {failed!r}"

    seen = _poll(
        lambda: _scheduler_tags(sched, arn),
        lambda t: _KEY in t,
        "the Tagging API's tag appearing in Scheduler's ListTagsForResource",
    )
    assert seen == {"sim2real": CHECK, _KEY: value}, f"Scheduler reports tags {seen!r}"

    found = _poll(
        lambda: _tagged_by_value(rgt, value),
        lambda f: arn in f,
        "GetResources finding the schedule group by its new tag",
    )
    assert list(found) == [arn], f"GetResources by the new tag found {len(found)} resource(s)"
    assert found[arn] == {"sim2real": CHECK, _KEY: value}, (
        f"GetResources reports the group's tags as {found[arn]!r}"
    )

    failed = rgt.untag_resources(ResourceARNList=[arn], TagKeys=[_KEY])["FailedResourcesMap"]
    assert failed == {}, f"UntagResources reported failures for the schedule group: {failed!r}"
    after = _poll(
        lambda: _scheduler_tags(sched, arn),
        lambda t: _KEY not in t,
        "the removed tag leaving Scheduler's ListTagsForResource",
    )
    assert after == {"sim2real": CHECK}, f"after untagging, Scheduler reports tags {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
