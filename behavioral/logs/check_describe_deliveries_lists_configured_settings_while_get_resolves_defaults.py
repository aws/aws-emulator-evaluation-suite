"""describe-deliveries-lists-configured-settings-while-get-resolves-defaults."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-deliveries-lists-configured-settings-while-get-resolves-defaults"
GROUP = "deliveries"
SERVICES = ["logs", "s3"]

_FIELDS = (
    "arn", "deliveryDestinationArn", "deliveryDestinationType", "deliverySourceName",
    "fieldDelimiter", "id", "recordFields", "s3DeliveryConfiguration", "tags",
)
_IDENTITY = ("arn", "deliveryDestinationArn", "deliveryDestinationType", "deliverySourceName", "id")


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


def _new_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    req = {"Bucket": name}
    # us-east-1 is the one Region CreateBucket takes no LocationConstraint for
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete ``bucket`` after the objects log delivery may have written into it."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _template(logs) -> dict:
    pages = logs.get_paginator("describe_configuration_templates").paginate(
        service="s3", logTypes=["S3_SERVER_ACCESS_LOGS"], deliveryDestinationTypes=["S3"],
    )
    found = [t for p in pages for t in p.get("configurationTemplates", [])]
    assert len(found) == 1, f"expected one s3 access-log template for S3, found {len(found)}"
    return found[0]


def _views_agree(logs, delivery_id: str, fields=_FIELDS, budget_s: float = 60.0) -> dict:
    """Poll until the DescribeDeliveries item agrees with GetDelivery on ``fields``; both views."""
    deadline = time.monotonic() + budget_s
    while True:
        item = None
        for page in logs.get_paginator("describe_deliveries").paginate():
            for d in page.get("deliveries", []):
                if d["id"] == delivery_id:
                    item = d
        got = logs.get_delivery(id=delivery_id)["delivery"]
        diff = None if item is None else {
            f: (item.get(f), got.get(f)) for f in fields if item.get(f) != got.get(f)
        }
        if diff == {}:
            return item, got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"DescribeDeliveries and GetDelivery never agreed in {budget_s}s: "
                f"{'not listed' if item is None else diff!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetDelivery resolves a default delivery's record fields and S3 path from its template while
    DescribeDeliveries lists only what was configured; once both are set, the two views agree on all.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeDeliveries.html
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    tpl = _template(logs)
    defaults = tpl["defaultDeliveryConfigValues"]
    suffix_fields = tpl["allowedSuffixPathFields"]
    assert len(suffix_fields) >= 2 and tpl["allowedOutputFormats"], (
        f"template offers suffix fields {suffix_fields!r} formats {tpl['allowedOutputFormats']!r}"
    )
    new_suffix = "".join(f"{{{f}}}/" for f in suffix_fields[:2])

    source_bucket = _new_bucket(ctx, s3, "sim2real-dlv-src-")
    sink_bucket = _new_bucket(ctx, s3, "sim2real-dlv-dst-")
    s3.put_bucket_policy(Bucket=sink_bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "delivery.logs.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{sink_bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account,
                                           "s3:x-amz-acl": "bucket-owner-full-control"}},
        }],
    }))

    source = ctx.unique_name("sim2real-dlv-s-")
    logs.put_delivery_source(name=source, resourceArn=f"arn:aws:s3:::{source_bucket}",
                             logType="S3_SERVER_ACCESS_LOGS", tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_source(name=source),
                             "ResourceNotFoundException"))
    dest = logs.put_delivery_destination(
        name=ctx.unique_name("sim2real-dlv-d-"), outputFormat=tpl["allowedOutputFormats"][0],
        deliveryDestinationConfiguration={"destinationResourceArn": f"arn:aws:s3:::{sink_bucket}"},
        tags={"sim2real": CHECK},
    )["deliveryDestination"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_destination(name=dest["name"]),
                             "ResourceNotFoundException"))

    created = logs.create_delivery(
        deliverySourceName=source, deliveryDestinationArn=dest["arn"], tags={"sim2real": CHECK},
    )["delivery"]
    delivery_id = created["id"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery(id=delivery_id),
                             "ResourceNotFoundException"))

    item, got = _views_agree(logs, delivery_id, _IDENTITY)
    assert got["deliverySourceName"] == source and got["deliveryDestinationArn"] == dest["arn"], (
        f"delivery pairs {got.get('deliverySourceName')!r} with a destination other than its own"
    )
    assert got["deliveryDestinationType"] == "S3", (
        f"delivery to a bucket typed {got.get('deliveryDestinationType')!r}, expected 'S3'"
    )
    assert got["recordFields"] == defaults["recordFields"], (
        f"a delivery created without record fields reads {len(got.get('recordFields', []))} "
        f"of them, not the template's {len(defaults['recordFields'])} defaults in order"
    )
    assert got.get("s3DeliveryConfiguration") == defaults["s3DeliveryConfiguration"], (
        f"a delivery created without S3 settings reads {got.get('s3DeliveryConfiguration')!r}, "
        f"not the template default {defaults['s3DeliveryConfiguration']!r}"
    )
    unset = sorted(k for k in ("recordFields", "s3DeliveryConfiguration") if k in item)
    assert unset == [], (
        f"DescribeDeliveries reports {unset!r} for a delivery that never set them; "
        "the listing carries only configured settings"
    )

    wanted = {"suffixPath": new_suffix, "enableHiveCompatiblePath": True}
    fields = list(defaults["recordFields"])
    logs.update_delivery_configuration(
        id=delivery_id, recordFields=fields, s3DeliveryConfiguration=wanted,
    )

    deadline = time.monotonic() + 60
    while True:
        item, got = _views_agree(logs, delivery_id)
        if got.get("s3DeliveryConfiguration") == wanted:
            break
        assert time.monotonic() < deadline, (
            f"GetDelivery reads {got.get('s3DeliveryConfiguration')!r} after updating to {wanted!r}"
        )
        time.sleep(2)
    assert item.get("recordFields") == fields, (
        f"once set explicitly, the listed delivery reads {len(item.get('recordFields') or [])} "
        f"record fields, expected the {len(fields)} sent, in order"
    )
    assert got["id"] == delivery_id and got["arn"] == created["arn"], (
        "the update changed the delivery's identity"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
