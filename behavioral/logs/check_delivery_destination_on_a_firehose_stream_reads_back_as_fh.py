"""delivery-destination-on-a-firehose-stream-reads-back-as-fh."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delivery-destination-on-a-firehose-stream-reads-back-as-fh"
GROUP = "delivery-destinations"
SERVICES = ["logs"]

_MISSING = "Requested Delivery Destination does not exist in this account."
_TAGS_ON_UPDATE = "Tags can only be provided when a resource is being created, not updated."
_FORMAT_ON_UPDATE = (
    "Update to existing Delivery Destination with new Output Format is not allowed. "
    "Please create a new Delivery Destination instead."
)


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


def _clear_bucket(s3, bucket: str) -> None:
    """Delete what the stream may have written, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_stream(firehose, name: str) -> None:
    """Delete the stream and wait until it is gone, so its role and bucket outlive it."""
    try:
        firehose.delete_delivery_stream(DeliveryStreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240.0
    while True:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"delivery stream {name} still present 240 s after its delete")
        time.sleep(2.0)


def _drop_role(iam, role: str, policy: str) -> None:
    """Remove the inline policy, then the role."""
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    iam.delete_role(RoleName=role)


def _create_stream(firehose, name: str, role_arn: str, bucket_arn: str) -> None:
    """Create a DirectPut stream into the bucket, retrying while the new role is not yet usable."""
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=name,
                DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={"RoleARN": role_arn, "BucketARN": bucket_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK},
                      {"Key": "LogDeliveryEnabled", "Value": "true"}],
            )
            return
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it to Firehose.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))


def _listed(logs, name: str, ctx) -> list:
    """The DescribeDeliveryDestinations rows named ``name``, polled until one shows."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 60.0))
    while True:
        rows, token = [], None
        while True:
            page = logs.describe_delivery_destinations(**({"nextToken": token} if token else {}))
            rows.extend(d for d in page["deliveryDestinations"] if d["name"] == name)
            token = page.get("nextToken")
            if not token or time.monotonic() > deadline:
                break
        if rows or time.monotonic() > deadline:
            return rows
        time.sleep(1.0)


def _gone(logs, name: str, ctx):
    """Poll GetDeliveryDestination until it is refused; return that refusal."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 60.0))
    while True:
        try:
            logs.get_delivery_destination(name=name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        assert time.monotonic() < deadline, "the deleted destination still reads back"
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A delivery destination on a Firehose stream ARN is typed FH and reads back with that ARN;
    a re-put with tags is refused with ConflictException, one with a new output format with
    ValidationException, an unchanged re-put succeeds, and a deleted one is not found.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutDeliveryDestination.html
    """
    logs = ctx.client("logs")
    firehose = ctx.client("firehose")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-fhdd-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    role = ctx.unique_name("sim2real-fhdd-role-")
    policy = "sim2real-fhdd-write"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}},
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:GetObject"],
            "Resource": [bucket_arn, f"{bucket_arn}/*"],
        }],
    }))

    stream = ctx.unique_name("sim2real-fhdd-stream-")
    ctx.on_cleanup(lambda: _drop_stream(firehose, stream))
    _create_stream(firehose, stream, role_arn, bucket_arn)
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(300.0, left - 300.0))
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=stream)
        status = desc["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            break
        assert status == "CREATING", f"delivery stream reached {status!r}, not ACTIVE"
        assert time.monotonic() < deadline, "delivery stream did not become ACTIVE in time"
        time.sleep(2.0)
    stream_arn = desc["DeliveryStreamDescription"]["DeliveryStreamARN"]

    name = ctx.unique_name("sim2real-fhdd-dd-")
    config = {"destinationResourceArn": stream_arn}
    made = logs.put_delivery_destination(
        name=name, outputFormat="json", deliveryDestinationConfiguration=config,
        tags={"sim2real": CHECK},
    )["deliveryDestination"]
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_delivery_destination(name=name), "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:{partition}:logs:{re.escape(ctx.region)}:{ctx.account}:delivery-destination:"
        rf"{re.escape(name)}", made["arn"],
    ), f"delivery destination ARN has an unexpected form: {made['arn']!r}"
    assert made["deliveryDestinationType"] == "FH", (
        f"a Firehose stream ARN made a {made['deliveryDestinationType']!r} destination"
    )

    read = logs.get_delivery_destination(name=name)["deliveryDestination"]
    assert read["deliveryDestinationType"] == "FH", f"GetDeliveryDestination reads {read!r}"
    assert read["deliveryDestinationConfiguration"]["destinationResourceArn"] == stream_arn, (
        "GetDeliveryDestination names resource "
        f"{read['deliveryDestinationConfiguration']['destinationResourceArn']!r}, not the stream"
    )
    assert read["outputFormat"] == "json", f"output format reads {read['outputFormat']!r}"

    for change, expected in (
        ({"outputFormat": "json", "tags": {"sim2real": CHECK}},
         ("ConflictException", _TAGS_ON_UPDATE)),
        ({"outputFormat": "plain"}, ("ValidationException", _FORMAT_ON_UPDATE)),
    ):
        try:
            logs.put_delivery_destination(
                name=name, deliveryDestinationConfiguration=config, **change
            )
            refused = None
        except ClientError as exc:
            refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        assert refused == expected, f"re-putting the destination with {change!r} gave {refused!r}"
        kept = logs.get_delivery_destination(name=name)["deliveryDestination"]
        assert kept["outputFormat"] == "json", (
            f"a refused re-put still changed the output format to {kept['outputFormat']!r}"
        )

    same = logs.put_delivery_destination(
        name=name, outputFormat="json", deliveryDestinationConfiguration=config,
    )["deliveryDestination"]
    assert (same["arn"], same["deliveryDestinationType"], same["outputFormat"]) == (
        made["arn"], "FH", "json"
    ), f"an unchanged re-put returned {same!r}"

    listed = _listed(logs, name, ctx)
    assert len(listed) == 1 and listed[0]["deliveryDestinationType"] == "FH", (
        f"DescribeDeliveryDestinations lists {listed!r} for the destination"
    )

    logs.delete_delivery_destination(name=name)
    code, msg = _gone(logs, name, ctx)
    assert (code, msg) == ("ResourceNotFoundException", _MISSING), (
        f"a deleted destination reads {code!r} {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
