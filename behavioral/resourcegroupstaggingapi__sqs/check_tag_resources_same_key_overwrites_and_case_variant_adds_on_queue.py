"""tag-resources-same-key-overwrites-and-case-variant-adds-on-queue."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-same-key-overwrites-and-case-variant-adds-on-queue"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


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


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by what the runner has left less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _discovered(rgt, key: str, value: str) -> dict:
    """ARN -> tags of every SQS queue GetResources returns for one key and value, all pages."""
    found = {}
    pages = rgt.get_paginator("get_resources").paginate(
        ResourceTypeFilters=["sqs:queue"], TagFilters=[{"Key": key, "Values": [value]}]
    )
    for page in pages:
        for row in page["ResourceTagMappingList"]:
            found[row["ResourceARN"]] = {t["Key"]: t["Value"] for t in row["Tags"]}
    return found


def _until(ctx, read, done, what: str):
    """Poll ``read()`` until ``done(value)``; raise quoting the last value."""
    deadline = time.monotonic() + _budget_s(ctx, 180.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResources on an SQS queue overwrites the value of a key the queue already carries and
    adds a key differing only in case as a second tag; SQS and tag discovery both agree.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-tags.html
    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    rgt = ctx.client("resourcegroupstaggingapi")
    sqs = ctx.client("sqs")

    name = ctx.unique_name("sim2real-xsvc-rgtcase-")
    first, second, upper = f"{name}-first", f"{name}-second", f"{name}-upper"
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK, "team": first})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    _until(ctx, lambda: _discovered(rgt, "team", first), lambda f: arn in f,
           "GetResources listing the queue under its native tag")

    failed = rgt.tag_resources(
        ResourceARNList=[arn], Tags={"team": second, "Team": upper}
    ).get("FailedResourcesMap", {})
    assert failed == {}, f"TagResources on the queue should fail no entry, got {failed!r}"

    want = {"sim2real": CHECK, "team": second, "Team": upper}
    native = _until(ctx, lambda: sqs.list_queue_tags(QueueUrl=url).get("Tags", {}),
                    lambda t: t == want, f"ListQueueTags equal to {want!r}")
    assert native["team"] == second and native["Team"] == upper, (
        f"'team' should be overwritten and 'Team' kept apart: {native!r}")

    by_second = _until(ctx, lambda: _discovered(rgt, "team", second),
                       lambda f: arn in f, "GetResources listing the queue under the new value")
    assert by_second[arn] == want, (
        f"GetResources should report the queue's tags as {want!r}, got {by_second[arn]!r}")
    by_upper = _until(ctx, lambda: _discovered(rgt, "Team", upper),
                      lambda f: arn in f, "GetResources listing the queue under 'Team'")
    assert by_upper[arn] == want, (
        f"the 'Team' filter should report the same tags {want!r}, got {by_upper[arn]!r}")
    stale = _until(ctx, lambda: _discovered(rgt, "team", first),
                   lambda f: arn not in f, "GetResources dropping the overwritten value")
    assert arn not in stale, f"the overwritten value still finds the queue: {sorted(stale)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
