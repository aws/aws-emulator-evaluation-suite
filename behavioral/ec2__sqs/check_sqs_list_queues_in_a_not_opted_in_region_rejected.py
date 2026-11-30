"""sqs-list-queues-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-list-queues-in-a-not-opted-in-region-rejected"
GROUP = "queue-inventory-region-sweep"
SERVICES = ["ec2", "sqs"]

_CODE = "InvalidClientTokenId"
_MESSAGE = "The security token included in the request is invalid."


def _first_closed_region(ec2) -> str:
    regions = ec2.describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"]
    assert regions, "DescribeRegions reports no Region in opt-in-status not-opted-in"
    return min(r["RegionName"] for r in regions)


def _queue_urls(sqs, prefix: str) -> list:
    pages = sqs.get_paginator("list_queues").paginate(QueueNamePrefix=prefix)
    return [u for page in pages for u in page.get("QueueUrls", [])]


def _drop_queue(sqs, url: str) -> None:
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListQueues in a Region the account has not opted in to is refused as an invalid security
    token instead of listing queues, while in the account's own Region it lists the check's queue.
    """
    away = _first_closed_region(ctx.client("ec2"))
    assert away != ctx.region, f"the check's Region {ctx.region!r} is reported not-opted-in"

    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-sqs-optin-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": name})["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))

    # ListQueues is eventually consistent after CreateQueue: poll until the new queue shows up.
    deadline = time.monotonic() + 90
    seen = _queue_urls(sqs, name)
    while url not in seen and time.monotonic() < deadline:
        time.sleep(2)
        seen = _queue_urls(sqs, name)
    assert seen == [url], f"ListQueues(QueueNamePrefix) in {ctx.region} returned {len(seen)} URLs, not the new queue"

    try:
        answer = ctx.client("sqs", region=away).list_queues(QueueNamePrefix=name)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"ListQueues in the not-opted-in Region {away!r} answered {answer!r}")
    assert code == _CODE, f"ListQueues in {away!r} raised {code!r}, expected {_CODE!r}"
    assert message == _MESSAGE, f"the {_CODE} message was {message!r}, expected {_MESSAGE!r}"

    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    assert attrs["QueueArn"] == f"arn:aws:sqs:{ctx.region}:{ctx.account}:{name}", (
        f"after the refused call the queue reports the ARN {attrs['QueueArn']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
