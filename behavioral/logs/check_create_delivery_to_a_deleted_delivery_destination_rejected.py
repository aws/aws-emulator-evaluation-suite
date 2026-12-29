"""create-delivery-to-a-deleted-delivery-destination-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-delivery-to-a-deleted-delivery-destination-rejected"
GROUP = "deliveries"
SERVICES = ["logs"]

_NO_DEST = "Requested Delivery Destination does not exist in this account."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(fn):
    """``(code, message)`` while ``fn`` is refused, ``("present", None)`` while it still answers."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return "present", None


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version in ``bucket``, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _new_bucket(ctx, s3, prefix: str, partition: str) -> str:
    """A tagged bucket owned by this check; returns its ARN."""
    name = ctx.unique_name(prefix).lower()
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=name: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return f"arn:{partition}:s3:::{name}"


def _source_deliveries(logs, source: str) -> list:
    """Every delivery listed for ``source``."""
    out, token = [], None
    while True:
        kwargs = {"deliverySourceNames": [source]}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_deliveries(**kwargs)
        out.extend(page["deliveries"])
        token = page.get("nextToken")
        if not token:
            return out


def _poll(read, done, ctx):
    """Poll ``read()`` until ``done(value)``; raise quoting the last value."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 60.0))
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached; last read {value!r}")
        time.sleep(1.0)
        value = read()
    return value


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDelivery naming the ARN of a delivery destination that was deleted is refused with
    ResourceNotFoundException and pairs nothing; re-creating that destination makes the same call work.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateDelivery.html
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    labels = {"sim2real": CHECK}

    target = _new_bucket(ctx, s3, "sim2real-ddgone-dst-", partition)
    origin = _new_bucket(ctx, s3, "sim2real-ddgone-src-", partition)

    source = ctx.unique_name("sim2real-ddgone-ds-")
    logs.put_delivery_source(
        name=source, resourceArn=origin, logType="S3_SERVER_ACCESS_LOGS", tags=labels
    )
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_delivery_source(name=source), "ResourceNotFoundException",
    ))

    dest_name = ctx.unique_name("sim2real-ddgone-dd-")
    config = {"destinationResourceArn": target}
    dest_arn = logs.put_delivery_destination(
        name=dest_name, deliveryDestinationConfiguration=config, tags=labels
    )["deliveryDestination"]["arn"]
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_delivery_destination(name=dest_name), "ResourceNotFoundException",
    ))
    assert dest_arn.endswith(f":{ctx.account}:delivery-destination:{dest_name}"), (
        f"delivery destination ARN has an unexpected form: {dest_arn!r}"
    )

    logs.delete_delivery_destination(name=dest_name)
    _poll(lambda: _outcome(lambda: logs.get_delivery_destination(name=dest_name)),
          lambda got: got == ("ResourceNotFoundException", _NO_DEST), ctx)

    # A delivery the target wrongly accepts is still removed by the source's own listing.
    def _drop_source_deliveries():
        for d in _source_deliveries(logs, source):
            _teardown(lambda i=d["id"]: logs.delete_delivery(id=i), "ResourceNotFoundException")()

    ctx.on_cleanup(_drop_source_deliveries)
    code, msg = _refusal(
        lambda: logs.create_delivery(deliverySourceName=source, deliveryDestinationArn=dest_arn)
    )
    assert (code, msg) == ("ResourceNotFoundException", _NO_DEST), (
        f"CreateDelivery to a deleted destination answered {code!r} {msg!r}"
    )
    listed = _source_deliveries(logs, source)
    assert listed == [], f"the refused pairing left deliveries for the source: {listed!r}"

    again = logs.put_delivery_destination(
        name=dest_name, deliveryDestinationConfiguration=config, tags=labels
    )["deliveryDestination"]["arn"]
    assert again == dest_arn, f"re-created destination ARN {again!r} differs from the deleted one"

    delivery = logs.create_delivery(
        deliverySourceName=source, deliveryDestinationArn=dest_arn, tags=labels
    )["delivery"]
    ctx.on_cleanup(_teardown(
        lambda i=delivery["id"]: logs.delete_delivery(id=i), "ResourceNotFoundException",
    ))
    got = logs.get_delivery(id=delivery["id"])["delivery"]
    assert (got["deliverySourceName"], got["deliveryDestinationArn"]) == (source, dest_arn), (
        f"the restored pairing reads {got['deliverySourceName']!r} -> "
        f"{got['deliveryDestinationArn']!r}"
    )
    rows = _poll(lambda: _source_deliveries(logs, source), lambda r: len(r) == 1, ctx)
    assert rows[0]["id"] == delivery["id"], f"the source lists deliveries {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
