"""update-destination-invalid-compression-format-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-invalid-compression-format-rejected"
GROUP = "update-destination"
SERVICES = ["firehose", "iam", "s3"]

_INVALID_COMPRESSION_FORMAT = (
    "ValidationException",
    "1 validation error detected: Value at 'extendedS3DestinationUpdate.compressionFormat' "
    "failed to satisfy constraint: Member must satisfy enum value set: "
    "[ZIP, ZSTD, HADOOP_SNAPPY, Snappy, GZIP, UNCOMPRESSED]",
)

_TRUST_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def expect_error(fn, code, message):
    got_code, got_message = _error(fn)
    assert got_code == code, f"expected {code}, got {got_code}: {got_message!r}"
    assert got_message == message, f"expected message {message!r}, got {got_message!r}"


def _teardown(undo, *not_found: str):
    """Cleanup running undo(); only the resource's own not_found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _bucket_arn(name: str) -> str:
    return f"arn:aws:s3:::{name}"


def _describe(ctx, name: str) -> dict:
    return ctx.client("firehose").describe_delivery_stream(DeliveryStreamName=name)[
        "DeliveryStreamDescription"
    ]


def _create_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-fh-badcompupd-bkt-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-behavioral-check", "Value": CHECK}]}
    )

    def _empty_and_delete():
        objs = s3.list_objects_v2(Bucket=name).get("Contents", [])
        if objs:
            s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": o["Key"]} for o in objs]})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    return name


def _create_role(ctx, bucket_arn: str) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-fh-badcompupd-role-")
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST_POLICY),
        Tags=[{"Key": "sim2real-behavioral-check", "Value": CHECK}],
    )
    role_arn = role["Role"]["Arn"]
    policy_name = ctx.unique_name("sim2real-fh-badcompupd-policy-")
    access_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:AbortMultipartUpload",
                    "s3:GetBucketLocation",
                    "s3:GetObject",
                    "s3:ListBucket",
                    "s3:ListBucketMultipartUploads",
                    "s3:PutObject",
                ],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(access_policy))
    # on_cleanup runs LIFO: register delete_role first so delete_role_policy (registered
    # after) runs first, before the role that still carries the inline policy.
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name), "NoSuchEntity"))
    return role_arn


def _create_stream_retrying(ctx, firehose, role_arn: str, *, timeout_s: float = 90.0,
                            interval_s: float = 5.0, **kwargs) -> dict:
    """CreateDeliveryStream, retrying only Firehose's exact refusal for a role it cannot assume
    yet, which a freshly created role answers until IAM propagates it."""
    propagating = (
        "InvalidArgumentException",
        f"Firehose is unable to assume role {role_arn}. Please check the role provided.",
    )
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return firehose.create_delivery_stream(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == propagating and time.monotonic() < deadline:
                time.sleep(interval_s)
                continue
            raise


def _delete_stream_and_wait(ctx, name: str, timeout_s: float = 300.0, interval_s: float = 5.0) -> None:
    """Delete the stream and wait until DescribeDeliveryStream answers ResourceNotFoundException,
    so the role, policy and bucket it uses are removed only once it is gone."""
    firehose = ctx.client("firehose")
    try:
        firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            status = _describe(ctx, name)["DeliveryStreamStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"delivery stream {name} still {status!r} {timeout_s}s after delete")
        time.sleep(interval_s)


def _wait_active(ctx, name: str, timeout_s: float = 120.0, interval_s: float = 3.0) -> dict:
    return _poll_until(
        lambda: _describe(ctx, name),
        lambda d: d["DeliveryStreamStatus"] == "ACTIVE",
        timeout_s=timeout_s,
        interval_s=interval_s,
        description=f"delivery stream {name} reaching ACTIVE",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDestination with a CompressionFormat outside the enum fails with ValidationException
    and the exact enum-constraint message, leaving VersionId and CompressionFormat unchanged; a
    later update with a valid CompressionFormat still applies and advances VersionId by one."""
    firehose = ctx.client("firehose")
    bucket = _create_bucket(ctx)
    bucket_arn = _bucket_arn(bucket)
    role_arn = _create_role(ctx, bucket_arn)

    name = ctx.unique_name("sim2real-fh-badcompupd-stream-")
    _create_stream_retrying(
        ctx,
        firehose,
        role_arn,
        DeliveryStreamName=name,
        ExtendedS3DestinationConfiguration={
            "RoleARN": role_arn,
            "BucketARN": bucket_arn,
            "CompressionFormat": "UNCOMPRESSED",
        },
        Tags=[{"Key": "sim2real-behavioral-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_stream_and_wait(ctx, name))
    _wait_active(ctx, name)

    desc = _describe(ctx, name)
    version_0 = desc["VersionId"]
    destination_id = desc["Destinations"][0]["DestinationId"]
    initial_format = desc["Destinations"][0]["ExtendedS3DestinationDescription"]["CompressionFormat"]
    assert initial_format == "UNCOMPRESSED", f"expected initial CompressionFormat UNCOMPRESSED, got {initial_format!r}"

    expect_error(
        lambda: firehose.update_destination(
            DeliveryStreamName=name,
            CurrentDeliveryStreamVersionId=version_0,
            DestinationId=destination_id,
            ExtendedS3DestinationUpdate={"CompressionFormat": "BOGUS_FORMAT"},
        ),
        *_INVALID_COMPRESSION_FORMAT,
    )

    # Effect absent: VersionId and CompressionFormat stay exactly as they were.
    desc_after_reject = _describe(ctx, name)
    assert desc_after_reject["VersionId"] == version_0, (
        f"VersionId changed to {desc_after_reject['VersionId']!r} despite the rejected update, "
        f"expected it to stay {version_0!r}"
    )
    rejected_format = desc_after_reject["Destinations"][0]["ExtendedS3DestinationDescription"]["CompressionFormat"]
    assert rejected_format == "UNCOMPRESSED", (
        f"CompressionFormat changed to {rejected_format!r} despite the rejected update"
    )

    # Positive control: a valid CompressionFormat is accepted and advances VersionId by exactly one.
    firehose.update_destination(
        DeliveryStreamName=name,
        CurrentDeliveryStreamVersionId=version_0,
        DestinationId=destination_id,
        ExtendedS3DestinationUpdate={"CompressionFormat": "ZIP"},
    )
    desc_after_update = _poll_until(
        lambda: _describe(ctx, name),
        lambda d: d["VersionId"] != version_0,
        timeout_s=60.0,
        interval_s=3.0,
        description="VersionId advancing after a valid UpdateDestination",
    )
    assert desc_after_update["VersionId"] == str(int(version_0) + 1), (
        f"expected VersionId to increment by one from {version_0!r}, got {desc_after_update['VersionId']!r}"
    )
    updated_format = desc_after_update["Destinations"][0]["ExtendedS3DestinationDescription"]["CompressionFormat"]
    assert updated_format == "ZIP", f"expected CompressionFormat to become ZIP, got {updated_format!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
