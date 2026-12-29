"""create-delivery-fan-in-pairs-each-source-with-the-shared-destination."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-delivery-fan-in-pairs-each-source-with-the-shared-destination"
GROUP = "deliveries"
SERVICES = ["logs"]

_GONE = "Requested Delivery does not exist in this account."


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


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object version in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, prefix: str, partition: str) -> str:
    """Create a tagged bucket of this check's own and return its ARN."""
    name = ctx.unique_name(prefix).lower()
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda b=name: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return f"arn:{partition}:s3:::{name}"


def _deliveries_of(logs, sources: list) -> dict:
    """``{delivery id: (source name, destination ARN)}`` for the deliveries of ``sources``."""
    found, token = {}, None
    while True:
        kwargs = {"deliverySourceNames": sources}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_deliveries(**kwargs)
        for d in page["deliveries"]:
            found[d["id"]] = (d["deliverySourceName"], d["deliveryDestinationArn"])
        token = page.get("nextToken")
        if not token:
            return found


def _until(read, want, ctx):
    """Poll ``read()`` until it equals ``want``; raise with the last answer."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 60.0))
    got = read()
    while got != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"read {got!r}, expected {want!r}")
        time.sleep(1.0)
        got = read()
    return got


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Two delivery sources paired with one delivery destination make two deliveries, each pairing
    exactly its own source with that destination; deleting one leaves the other's pairing intact.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateDelivery.html
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    tagset = {"sim2real": CHECK}

    dest_bucket = _bucket(ctx, s3, "sim2real-fanin-dst-", partition)
    dest_name = ctx.unique_name("sim2real-fanin-dd-")
    dest = logs.put_delivery_destination(
        name=dest_name, deliveryDestinationConfiguration={"destinationResourceArn": dest_bucket},
        tags=tagset,
    )["deliveryDestination"]
    ctx.on_cleanup(_teardown(
        lambda n=dest_name: logs.delete_delivery_destination(name=n), "ResourceNotFoundException",
    ))
    dest_arn = dest["arn"]
    assert re.fullmatch(
        rf"arn:{partition}:logs:{re.escape(ctx.region)}:{ctx.account}:delivery-destination:"
        rf"{re.escape(dest_name)}", dest_arn,
    ), f"delivery destination ARN has an unexpected form: {dest_arn!r}"

    sources = []
    for tag in ("a", "b"):
        bucket_arn = _bucket(ctx, s3, f"sim2real-fanin-src{tag}-", partition)
        src = ctx.unique_name(f"sim2real-fanin-ds{tag}-")
        logs.put_delivery_source(
            name=src, resourceArn=bucket_arn, logType="S3_SERVER_ACCESS_LOGS", tags=tagset
        )
        ctx.on_cleanup(_teardown(
            lambda n=src: logs.delete_delivery_source(name=n), "ResourceNotFoundException",
        ))
        sources.append(src)
    src_a, src_b = sources

    ids = {}
    for src in sources:
        delivery = logs.create_delivery(
            deliverySourceName=src, deliveryDestinationArn=dest_arn, tags=tagset
        )["delivery"]
        ctx.on_cleanup(_teardown(
            lambda i=delivery["id"]: logs.delete_delivery(id=i), "ResourceNotFoundException",
        ))
        assert delivery["deliverySourceName"] == src, f"delivery for {src!r} reads {delivery!r}"
        assert delivery["deliveryDestinationArn"] == dest_arn, (
            f"delivery for its source names destination {delivery['deliveryDestinationArn']!r}"
        )
        ids[src] = delivery["id"]
    assert ids[src_a] != ids[src_b], "two sources paired with one destination share a delivery id"

    for src, did in ids.items():
        got = logs.get_delivery(id=did)["delivery"]
        assert (got["deliverySourceName"], got["deliveryDestinationArn"]) == (src, dest_arn), (
            f"GetDelivery paired {got['deliverySourceName']!r} with "
            f"{got['deliveryDestinationArn']!r}, expected its own source and the shared destination"
        )
        assert got["deliveryDestinationType"] == "S3", (
            f"delivery to a bucket reads type {got['deliveryDestinationType']!r}"
        )

    _until(lambda: _deliveries_of(logs, sources),
           {ids[src_a]: (src_a, dest_arn), ids[src_b]: (src_b, dest_arn)}, ctx)

    logs.delete_delivery(id=ids[src_a])
    code, msg = _until(lambda: _outcome(lambda: logs.get_delivery(id=ids[src_a])),
                       ("ResourceNotFoundException", _GONE), ctx)
    assert (code, msg) == ("ResourceNotFoundException", _GONE), f"deleted delivery read {code!r}"

    _until(lambda: _deliveries_of(logs, sources), {ids[src_b]: (src_b, dest_arn)}, ctx)
    kept = logs.get_delivery(id=ids[src_b])["delivery"]
    assert (kept["deliverySourceName"], kept["deliveryDestinationArn"]) == (src_b, dest_arn), (
        f"the remaining delivery now pairs {kept['deliverySourceName']!r} with "
        f"{kept['deliveryDestinationArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
