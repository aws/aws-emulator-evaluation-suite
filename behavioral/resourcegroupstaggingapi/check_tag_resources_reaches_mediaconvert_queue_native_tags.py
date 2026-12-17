"""tag-resources-reaches-mediaconvert-queue-native-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-reaches-mediaconvert-queue-native-tags"
GROUP = "data-plane"
SERVICES = ["resourcegroupstaggingapi"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(ctx, probe, done, what: str, cap_s: float = 180.0):
    """Poll ``probe`` until ``done`` holds on its answer; raise quoting the last answer."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + cap
    last = probe()
    while not done(last):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {cap:.0f}s; last answer {last!r}")
        time.sleep(2.0)
        last = probe()
    return last


def _arns_with_key(rgt, key: str) -> set:
    found, token = set(), ""
    while True:
        page = rgt.get_resources(
            TagFilters=[{"Key": key}], **({"PaginationToken": token} if token else {})
        )
        found |= {m["ResourceARN"] for m in page["ResourceTagMappingList"]}
        token = page.get("PaginationToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """TagResources and UntagResources act on an Elemental MediaConvert queue: each change shows in
    MediaConvert's own tag list and in a GetResources tag query, beside an SQS queue.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    mc = ctx.client("mediaconvert")
    sqs = ctx.client("sqs")
    rgt = ctx.client("resourcegroupstaggingapi")

    mc_name = ctx.unique_name("sim2real-rgt-mcq-")
    mc_arn = mc.create_queue(Name=mc_name, Tags={"sim2real": CHECK})["Queue"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: mc.delete_queue(Name=mc_name), "NotFoundException"))
    assert mc_arn.startswith("arn:") and mc_arn.endswith(f":queues/{mc_name}"), (
        f"CreateQueue returned an ARN of unexpected shape: {mc_arn!r}"
    )

    sq_name = ctx.unique_name("sim2real-rgt-peer-")
    sq_url = sqs.create_queue(QueueName=sq_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=sq_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    sq_arn = sqs.get_queue_attributes(QueueUrl=sq_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    assert sq_arn.startswith("arn:") and sq_arn.endswith(f":{sq_name}"), (
        f"GetQueueAttributes returned a QueueArn of unexpected shape: {sq_arn!r}"
    )

    key = ctx.unique_name("sim2real-rgt-media-")
    tagged = rgt.tag_resources(ResourceARNList=[mc_arn, sq_arn], Tags={key: "encode"})
    assert tagged["FailedResourcesMap"] == {}, (
        f"tagging the MediaConvert queue and the SQS queue reported failures: "
        f"{tagged['FailedResourcesMap']!r}"
    )

    native = _settle(
        ctx,
        lambda: mc.list_tags_for_resource(Arn=mc_arn)["ResourceTags"]["Tags"],
        lambda t: t.get(key) == "encode",
        "MediaConvert's own tag list",
    )
    assert native == {"sim2real": CHECK, key: "encode"}, (
        f"MediaConvert lists the queue's tags as {native!r}; expected the create-time tag and "
        f"{key}=encode"
    )

    both = _settle(
        ctx,
        lambda: _arns_with_key(rgt, key),
        lambda s: s == {mc_arn, sq_arn},
        "the tag query for both queues",
    )
    assert both == {mc_arn, sq_arn}, f"the key query matched {sorted(both)!r}"

    removed = rgt.untag_resources(ResourceARNList=[mc_arn], TagKeys=[key])
    assert removed["FailedResourcesMap"] == {}, (
        f"untagging the MediaConvert queue reported failures: {removed['FailedResourcesMap']!r}"
    )

    native_after = _settle(
        ctx,
        lambda: mc.list_tags_for_resource(Arn=mc_arn)["ResourceTags"]["Tags"],
        lambda t: key not in t,
        "the untag in MediaConvert's own tag list",
    )
    assert native_after == {"sim2real": CHECK}, (
        f"after the untag MediaConvert lists {native_after!r}; only the create-time tag remains"
    )

    rest = _settle(
        ctx,
        lambda: _arns_with_key(rgt, key),
        lambda s: s == {sq_arn},
        "the tag query after the untag",
    )
    assert rest == {sq_arn}, (
        f"after untagging only the MediaConvert queue the key matched {sorted(rest)!r}, expected "
        f"the SQS queue alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
