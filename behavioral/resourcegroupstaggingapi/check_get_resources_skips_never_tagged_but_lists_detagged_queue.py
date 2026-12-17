"""get-resources-skips-never-tagged-but-lists-detagged-queue."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resources-skips-never-tagged-but-lists-detagged-queue"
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


def _sqs_mappings(rgt, wanted: set) -> dict:
    """ARN -> tag dict for the wanted ARNs, from every page of an sqs type query."""
    found, token = {}, ""
    while True:
        page = rgt.get_resources(
            ResourceTypeFilters=["sqs"], **({"PaginationToken": token} if token else {})
        )
        for m in page["ResourceTagMappingList"]:
            if m["ResourceARN"] in wanted:
                found[m["ResourceARN"]] = {t["Key"]: t["Value"] for t in m["Tags"]}
        token = page.get("PaginationToken")
        if not token:
            return found


def _by_arn_list(rgt, arns: list) -> dict:
    page = rgt.get_resources(ResourceARNList=arns)
    return {
        m["ResourceARN"]: {t["Key"]: t["Value"] for t in m["Tags"]}
        for m in page["ResourceTagMappingList"]
    }


def _queue(ctx, sqs, prefix: str, **extra) -> tuple:
    name = ctx.unique_name(prefix)
    url = sqs.create_queue(QueueName=name, **extra)["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert arn.startswith("arn:") and arn.endswith(f":{name}"), (
        f"GetQueueAttributes returned a QueueArn of unexpected shape: {arn!r}"
    )
    return url, arn


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetResources never lists a resource that was never tagged, while one whose tags were all
    removed stays listed with an empty tag set, by ARN list and by type filter alike.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetResources.html
    """
    sqs = ctx.client("sqs")
    rgt = ctx.client("resourcegroupstaggingapi")

    # The bare queue carries no tag at all: every lookup below names it by its ARN.
    bare_url, bare_arn = _queue(ctx, sqs, "sim2real-rgt-bare-")
    _, tagged_arn = _queue(ctx, sqs, "sim2real-rgt-tagged-", tags={"sim2real": CHECK})
    assert sqs.list_queue_tags(QueueUrl=bare_url).get("Tags", {}) == {}, (
        "the queue created without tags already lists tags"
    )

    listed = _settle(
        ctx,
        lambda: _by_arn_list(rgt, [bare_arn, tagged_arn]),
        lambda m: tagged_arn in m,
        "the tagged queue in an ARN-list query",
    )
    assert listed == {tagged_arn: {"sim2real": CHECK}}, (
        f"an ARN-list query for a never-tagged and a tagged queue returned {listed!r}; only the "
        f"tagged queue should appear"
    )

    scanned = _settle(
        ctx,
        lambda: _sqs_mappings(rgt, {bare_arn, tagged_arn}),
        lambda m: tagged_arn in m,
        "the tagged queue in an sqs type query",
    )
    assert scanned == {tagged_arn: {"sim2real": CHECK}}, (
        f"an sqs type query returned {scanned!r} for the two queues; the never-tagged queue "
        f"should be absent"
    )

    key = ctx.unique_name("sim2real-rgt-once-")
    added = rgt.tag_resources(ResourceARNList=[bare_arn], Tags={key: "brief"})
    assert added["FailedResourcesMap"] == {}, f"tagging failed: {added['FailedResourcesMap']!r}"
    _settle(
        ctx,
        lambda: _by_arn_list(rgt, [bare_arn]),
        lambda m: m.get(bare_arn) == {key: "brief"},
        "the first tag on the bare queue",
    )
    dropped = rgt.untag_resources(ResourceARNList=[bare_arn], TagKeys=[key])
    assert dropped["FailedResourcesMap"] == {}, f"untag failed: {dropped['FailedResourcesMap']!r}"

    native = _settle(
        ctx,
        lambda: sqs.list_queue_tags(QueueUrl=bare_url).get("Tags", {}),
        lambda t: t == {},
        "the untag in SQS's own tag list",
    )
    assert native == {}, f"SQS still lists tags {native!r} after the only tag was removed"

    detagged = _settle(
        ctx,
        lambda: _by_arn_list(rgt, [bare_arn]),
        lambda m: m.get(bare_arn) == {},
        "the de-tagged queue in an ARN-list query",
    )
    assert detagged == {bare_arn: {}}, (
        f"an ARN-list query for the de-tagged queue returned {detagged!r}; expected it listed "
        f"with an empty tag set"
    )

    rescanned = _settle(
        ctx,
        lambda: _sqs_mappings(rgt, {bare_arn, tagged_arn}),
        lambda m: m.get(bare_arn) == {},
        "the de-tagged queue in an sqs type query",
    )
    assert rescanned == {bare_arn: {}, tagged_arn: {"sim2real": CHECK}}, (
        f"an sqs type query returned {rescanned!r}; expected the de-tagged queue with no tags "
        f"and the tagged queue unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
