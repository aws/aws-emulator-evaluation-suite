"""elasticsearch-beside-extended-s3-destination-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "elasticsearch-beside-extended-s3-destination-rejected"
GROUP = "destinations"
SERVICES = ["firehose"]


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-fhdual-").lower()
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def _drop():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-fhdual-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop():
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="write-bucket", PolicyDocument=json.dumps(access))
    return arn


def _create_retrying(fh, **kwargs):
    """CreateDeliveryStream, retried while the new role is not yet assumable by Firehose."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "InvalidArgumentException" and "assume" in err.get("Message", "")
            if not retryable or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _remove_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"Firehose stream still present 45 s after its delete: {name}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stream takes exactly one destination: an Elasticsearch destination beside an extended S3
    one is refused and creates nothing, while the S3 destination alone makes a one-destination stream.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_CreateDeliveryStream.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")

    bucket = _bucket(ctx, s3)
    role_arn = _role(ctx, iam, bucket)
    partition = role_arn.split(":")[1]
    s3_destination = {"RoleARN": role_arn, "BucketARN": f"arn:{partition}:s3:::{bucket}"}

    control = ctx.unique_name("sim2real-fhdual-ok-")
    _create_retrying(
        fh,
        DeliveryStreamName=control,
        DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration=s3_destination,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_stream(fh, control), "ResourceNotFoundException"))
    deadline = time.monotonic() + _cap(ctx, 240.0)
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=control)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"control stream stuck in {desc['DeliveryStreamStatus']!r}")
        time.sleep(2.0)
    kinds = [sorted(k for k in d if k.endswith("DestinationDescription")) for d in desc["Destinations"]]
    assert kinds == [["ExtendedS3DestinationDescription", "S3DestinationDescription"]], (
        f"the control stream reports destinations {kinds!r}"
    )
    assert re.fullmatch(r"destinationId-\d+", desc["Destinations"][0]["DestinationId"]), (
        f"destination id has an unexpected form: {desc['Destinations'][0]['DestinationId']!r}"
    )

    refused = ctx.unique_name("sim2real-fhdual-two-")
    # Registered first: a target that wrongly accepts the request still has its stream removed.
    ctx.on_cleanup(_teardown(lambda: _remove_stream(fh, refused), "ResourceNotFoundException"))
    domain = ctx.unique_name("sim2real-nodomain-").lower()[:28]
    code, message = _refusal(lambda: fh.create_delivery_stream(
        DeliveryStreamName=refused,
        DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration=s3_destination,
        ElasticsearchDestinationConfiguration={
            "RoleARN": role_arn,
            "DomainARN": f"arn:{partition}:es:{ctx.region}:{ctx.account}:domain/{domain}",
            "IndexName": "records",
            "S3Configuration": s3_destination,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert (code, message) == (
        "InvalidArgumentException", "Exactly one destination configuration is supported for a Firehose"
    ), f"two destinations answered {(code, message)!r}"
    absent = _refusal(lambda: fh.describe_delivery_stream(DeliveryStreamName=refused))
    assert absent == ("ResourceNotFoundException", f"Firehose under account {ctx.account} not found."), (
        f"the refused name answered {absent!r} to DescribeDeliveryStream"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
