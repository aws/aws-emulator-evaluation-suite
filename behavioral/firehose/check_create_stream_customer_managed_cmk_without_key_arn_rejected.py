"""create-stream-customer-managed-cmk-without-key-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stream-customer-managed-cmk-without-key-arn-rejected"
GROUP = "encryption"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _gone_on(undo, *not_found):
    """A teardown that runs ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it was accepted: {answer!r}")


def _own_bucket(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fhcmk-").lower()
    args = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_then_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_gone_on(empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    return bucket


def _delivery_role(ctx, bucket):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fhcmk-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_gone_on(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver-to-own-bucket",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone_on(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver-to-own-bucket"),
        "NoSuchEntity"))
    return arn


def _wait_gone(fh, name, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = fh.describe_delivery_stream(
                DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still present in status {status!r} after {budget_s}s")
        time.sleep(2)


def _delete_stream(fh, name, budget_s):
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_gone(fh, name, budget_s)


def _create_when_role_usable(fh, request):
    """CreateDeliveryStream, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return fh.create_delivery_stream(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidArgumentException"
                           and "assume role" in err["Message"].lower())
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _wait_active(fh, name, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            return desc
        if desc["DeliveryStreamStatus"] == "CREATING_FAILED":
            raise AssertionError(f"stream creation failed: {desc.get('FailureDescription')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream stayed {desc['DeliveryStreamStatus']!r} for {budget_s}s, never ACTIVE")
        time.sleep(2)


def _stream_names(fh):
    names, start = [], None
    while True:
        args = {"Limit": 100}
        if start:
            args["ExclusiveStartDeliveryStreamName"] = start
        page = fh.list_delivery_streams(**args)
        names.extend(page["DeliveryStreamNames"])
        if not page["HasMoreDeliveryStreams"] or not page["DeliveryStreamNames"]:
            return names
        start = page["DeliveryStreamNames"][-1]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateDeliveryStream refuses KeyType CUSTOMER_MANAGED_CMK with no KeyARN and creates nothing,
    while the same request with AWS_OWNED_CMK, which needs no ARN, makes an encrypted stream.
    """
    fh = ctx.client("firehose")
    bucket = _own_bucket(ctx)
    role_arn = _delivery_role(ctx, bucket)

    def request(name, sse):
        return {
            "DeliveryStreamName": name,
            "DeliveryStreamType": "DirectPut",
            "DeliveryStreamEncryptionConfigurationInput": sse,
            "ExtendedS3DestinationConfiguration": {
                "RoleARN": role_arn,
                "BucketARN": f"arn:aws:s3:::{bucket}",
                "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
            },
            "Tags": [_TAG],
        }

    control = ctx.unique_name("sim2real-fhcmk-owned-")
    ctx.on_cleanup(lambda n=control: _delete_stream(fh, n, 50))
    _create_when_role_usable(fh, request(control, {"KeyType": "AWS_OWNED_CMK"}))
    desc = _wait_active(fh, control, 240)
    sse = desc["DeliveryStreamEncryptionConfiguration"]
    assert (sse["KeyType"], sse["Status"]) == ("AWS_OWNED_CMK", "ENABLED"), (
        f"control stream encryption reads {sse!r}, expected AWS_OWNED_CMK and ENABLED")
    assert "KeyARN" not in sse, f"an AWS-owned key must expose no KeyARN, got {sse!r}"
    put = fh.put_record(DeliveryStreamName=control, Record={"Data": b'{"probe": 1}\n'})
    assert put["Encrypted"] is True, (
        f"PutRecord on the SSE-enabled control reported Encrypted={put.get('Encrypted')!r}")

    refused = ctx.unique_name("sim2real-fhcmk-nokey-")
    ctx.on_cleanup(lambda n=refused: _delete_stream(fh, n, 50))
    got = _refusal(lambda: fh.create_delivery_stream(
        **request(refused, {"KeyType": "CUSTOMER_MANAGED_CMK"})))
    assert got == ("InvalidArgumentException",
                   "KeyARN has to be specified when KeyType is CUSTOMER_MANAGED_CMK"), (
        f"CUSTOMER_MANAGED_CMK without a KeyARN answered {got!r}")
    names = _stream_names(fh)
    assert refused not in names, "the refused stream name is listed: the refusal created a stream"
    assert control in names, "the control stream is missing from ListDeliveryStreams"

    _delete_stream(fh, control, 180)
    gone = _refusal(lambda: fh.describe_delivery_stream(DeliveryStreamName=control))
    assert gone[0] == "ResourceNotFoundException", (
        f"describing the deleted control answered {gone[0]!r}, expected ResourceNotFoundException")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
