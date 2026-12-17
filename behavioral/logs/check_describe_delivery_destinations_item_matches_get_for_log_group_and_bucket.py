"""describe-delivery-destinations-item-matches-get-for-log-group-and-bucket."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-delivery-destinations-item-matches-get-for-log-group-and-bucket"
GROUP = "delivery-destinations"
SERVICES = ["logs", "s3"]

_FIELDS = (
    "arn", "deliveryDestinationConfiguration", "deliveryDestinationType", "name",
    "outputFormat", "roleArn",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(logs) -> dict[str, dict]:
    seen: dict[str, dict] = {}
    for page in logs.get_paginator("describe_delivery_destinations").paginate():
        for item in page.get("deliveryDestinations", []):
            seen[item["name"]] = item
    return seen


def _diff(item: dict, got: dict) -> dict:
    return {f: (item.get(f), got.get(f)) for f in _FIELDS if item.get(f) != got.get(f)}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeDeliveryDestinations lists each destination exactly as GetDeliveryDestination reads it,
    with the type AWS derives from the target ARN: CWL for a log group, S3 for a bucket.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeDeliveryDestinations.html
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    group = ctx.unique_name("sim2real-ddst-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["arn"]
    group_arn = group_arn.removesuffix(":*")

    bucket = ctx.unique_name("sim2real-ddst-b-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region CreateBucket takes no LocationConstraint for
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    wanted = {
        ctx.unique_name("sim2real-dst-cwl-"): (group_arn, "json", "CWL"),
        ctx.unique_name("sim2real-dst-s3-"): (f"arn:aws:s3:::{bucket}", "plain", "S3"),
    }
    for name, (target, fmt, _) in wanted.items():
        logs.put_delivery_destination(
            name=name, outputFormat=fmt,
            deliveryDestinationConfiguration={"destinationResourceArn": target},
            tags={"sim2real": CHECK, "format": fmt},
        )
        ctx.on_cleanup(_teardown(lambda n=name: logs.delete_delivery_destination(name=n),
                                 "ResourceNotFoundException"))

    deadline = time.monotonic() + 60
    while True:
        listed = _listed(logs)
        missing = sorted(n for n in wanted if n not in listed)
        if not missing:
            break
        assert time.monotonic() < deadline, f"destinations {missing!r} never listed within 60s"
        time.sleep(2)

    for name, (target, fmt, kind) in wanted.items():
        got = logs.get_delivery_destination(name=name)["deliveryDestination"]
        item = listed[name]
        assert _diff(item, got) == {}, (
            f"destination {name!r}: list item and Get disagree on {_diff(item, got)!r}"
        )
        assert got["deliveryDestinationType"] == kind, (
            f"destination on {target!r} typed {got.get('deliveryDestinationType')!r}, expected {kind!r}"
        )
        assert got["deliveryDestinationConfiguration"] == {"destinationResourceArn": target}, (
            f"destination {name!r} configuration {got.get('deliveryDestinationConfiguration')!r}"
        )
        assert got["outputFormat"] == fmt, (
            f"destination {name!r} outputFormat {got.get('outputFormat')!r}, sent {fmt!r}"
        )
        assert got["arn"] == f"arn:aws:logs:{ctx.region}:{ctx.account}:delivery-destination:{name}", (
            f"destination {name!r} arn has an unexpected form; name segment {got['arn'].rsplit(':', 1)[-1]!r}"
        )
        inline = sorted(w for w, view in (("list", item), ("get", got)) if "tags" in view)
        assert inline == [], f"destination {name!r} carries tags inline in the {inline!r} view"
        own = logs.list_tags_for_resource(resourceArn=got["arn"])["tags"]
        assert own == {"sim2real": CHECK, "format": fmt}, (
            f"destination {name!r} tags read {own!r}, sent sim2real and format={fmt!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
