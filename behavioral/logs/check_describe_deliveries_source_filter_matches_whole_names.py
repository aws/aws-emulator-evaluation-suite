"""describe-deliveries-source-filter-matches-whole-names."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-deliveries-source-filter-matches-whole-names"
GROUP = "vended-delivery"
SERVICES = ["logs"]

_DELIVERY_ID = re.compile(r"[0-9A-Za-z]{1,64}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bucket(ctx, s3, name: str) -> str:
    """Create bucket ``name`` in the run's Region, register its emptying delete, return its ARN."""
    extra = {}
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)

    def drop() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return f"arn:aws:s3:::{name}"


def _filtered(logs, sources: list) -> set:
    """Ids of the deliveries DescribeDeliveries returns for ``sources``, paged to the end."""
    ids = set()
    for page in logs.get_paginator("describe_deliveries").paginate(deliverySourceNames=sources):
        ids.update(d["id"] for d in page["deliveries"])
    return ids


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeDeliveries deliverySourceNames matches whole source names: a name that is a prefix
    of another source returns only its own delivery, and a bare shared prefix returns none.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeDeliveries.html
    """
    logs, s3 = ctx.client("logs"), ctx.client("s3")
    stem = ctx.unique_name("sim2real-ddf-").lower()
    short, long_ = f"{stem}-src", f"{stem}-src-tail"
    target_arn = _bucket(ctx, s3, f"{stem}-dst")

    dest_name = f"{stem}-dest"
    dest = logs.put_delivery_destination(
        name=dest_name, deliveryDestinationConfiguration={"destinationResourceArn": target_arn},
        tags={"sim2real": CHECK})["deliveryDestination"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_destination(name=dest_name),
                             "ResourceNotFoundException"))
    assert dest["deliveryDestinationType"] == "S3", f"the bucket destination reads {dest!r}"

    ids = {}
    for source, suffix in ((short, "a"), (long_, "b")):
        source_arn = _bucket(ctx, s3, f"{stem}-{suffix}")
        logs.put_delivery_source(name=source, resourceArn=source_arn,
                                 logType="S3_SERVER_ACCESS_LOGS", tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=source: logs.delete_delivery_source(name=n),
                                 "ResourceNotFoundException"))
        made = logs.create_delivery(deliverySourceName=source, deliveryDestinationArn=dest["arn"],
                                    tags={"sim2real": CHECK})["delivery"]
        ctx.on_cleanup(_teardown(lambda i=made["id"]: logs.delete_delivery(id=i),
                                 "ResourceNotFoundException"))
        assert _DELIVERY_ID.fullmatch(made["id"]), f"delivery id {made['id']!r}"
        ids[source] = made["id"]

    want = {
        "short": {ids[short]},
        "long": {ids[long_]},
        "both": {ids[short], ids[long_]},
        "shared prefix": set(),
    }
    queries = {"short": [short], "long": [long_], "both": [short, long_], "shared prefix": [stem]}
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 120)))
    pause = 2.0
    while True:
        got = {label: _filtered(logs, names) for label, names in queries.items()}
        if got == want or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    shown = {k: sorted("short" if i == ids[short] else "long" if i == ids[long_] else "other"
                       for i in v) for k, v in got.items()}
    assert got == want, f"deliveries per deliverySourceNames filter: {shown!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
