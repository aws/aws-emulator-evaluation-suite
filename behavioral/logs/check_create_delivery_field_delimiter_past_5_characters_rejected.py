"""create-delivery-field-delimiter-past-5-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-delivery-field-delimiter-past-5-characters-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_TOO_LONG = (
    "1 validation error detected: Value at 'fieldDelimiter' failed to satisfy constraint: "
    "Member must have length less than or equal to 5"
)
_NOT_OFFERED = "Provided field delimiter is invalid for delivery destination's type"


def _gone(call, *codes):
    """A cleanup that runs ``call`` and treats any of ``codes`` as already deleted."""
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _empty_and_delete(s3, bucket):
    """Deletes ``bucket`` after removing any object a delivery wrote into it."""
    for _ in range(10):
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if not listed:
            break
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
    s3.delete_bucket(Bucket=bucket)


def _wait_delivery_gone(logs, delivery_id):
    """Deletes the delivery and reads it until it is not found."""
    logs.delete_delivery(id=delivery_id)
    for attempt in range(8):
        try:
            logs.get_delivery(id=delivery_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the delivery was still readable after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateDelivery refuses a fieldDelimiter past 5 characters on the length bound, and a 5-character
    one the source's template does not offer on its value; an offered delimiter is stored as sent.
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    events = ctx.client("events")

    bucket = ctx.unique_name("sim2real-dlm-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))

    bus = ctx.unique_name("sim2real-dlm-bus-")
    bus_arn = events.create_event_bus(Name=bus)["EventBusArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    source = ctx.unique_name("sim2real-dlm-src-")
    logs.put_delivery_source(name=source, resourceArn=bus_arn, logType="INFO_LOGS")
    ctx.on_cleanup(_gone(lambda: logs.delete_delivery_source(name=source),
                         "ResourceNotFoundException"))

    destination = ctx.unique_name("sim2real-dlm-dst-")
    dest_arn = logs.put_delivery_destination(
        name=destination, outputFormat="plain",
        deliveryDestinationConfiguration={"destinationResourceArn": f"arn:aws:s3:::{bucket}"},
    )["deliveryDestination"]["arn"]
    ctx.on_cleanup(_gone(lambda: logs.delete_delivery_destination(name=destination),
                         "ResourceNotFoundException"))

    def refused(delimiter):
        try:
            made = logs.create_delivery(deliverySourceName=source, deliveryDestinationArn=dest_arn,
                                        fieldDelimiter=delimiter)["delivery"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        ctx.on_cleanup(lambda: _wait_delivery_gone(logs, made["id"]))
        raise AssertionError(f"a fieldDelimiter of {delimiter!r} was accepted: {made!r}")

    past = refused(";" * 6)
    assert past == ("ValidationException", _TOO_LONG), f"a 6-character delimiter was answered {past!r}"

    at_bound = refused(";" * 5)
    assert at_bound == ("ValidationException", _NOT_OFFERED), (
        f"a 5-character delimiter was answered {at_bound!r}")

    stray = 0
    for page in logs.get_paginator("describe_deliveries").paginate():
        stray = sum(1 for d in page["deliveries"] if d["deliverySourceName"] == source)
        if stray:
            break
    assert not stray, f"refused creates left deliveries for the source: {stray}"

    made = logs.create_delivery(deliverySourceName=source, deliveryDestinationArn=dest_arn,
                                fieldDelimiter=",")["delivery"]
    ctx.on_cleanup(lambda: _wait_delivery_gone(logs, made["id"]))
    read = logs.get_delivery(id=made["id"])["delivery"]
    assert read.get("fieldDelimiter") == ",", (
        f"the delivery stores fieldDelimiter {read.get('fieldDelimiter')!r}, expected ','")
    assert read["deliverySourceName"] == source, f"read back source {read['deliverySourceName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
