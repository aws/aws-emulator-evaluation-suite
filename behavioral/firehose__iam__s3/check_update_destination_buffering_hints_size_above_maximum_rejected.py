"""update-destination-buffering-hints-size-above-maximum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-buffering-hints-size-above-maximum-rejected"
GROUP = "negative-classes"
SERVICES = ["firehose", "iam", "s3"]

_INITIAL_HINTS = {"SizeInMBs": 1, "IntervalInSeconds": 60}
_CREATE_BUDGET_S = 180.0
_ACTIVE_BUDGET_S = 180.0
_UPDATE_BUDGET_S = 180.0


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDestination with BufferingHints.SizeInMBs 129 is rejected with
    ValidationException and its exact message, leaves VersionId and the hints
    unchanged, and the boundary value 128 is accepted.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_UpdateDestination.html
    """
    firehose = ctx.client("firehose")
    bucket_arn, role_arn = _bucket_and_role(ctx)

    stream_name = ctx.unique_name("sim2real-fh-ud-")
    _create_stream_retrying(
        ctx,
        firehose,
        DeliveryStreamName=stream_name,
        ExtendedS3DestinationConfiguration={
            "RoleARN": role_arn,
            "BucketARN": bucket_arn,
            "BufferingHints": dict(_INITIAL_HINTS),
        },
    )
    ctx.on_cleanup(lambda: _force_delete_stream(firehose, stream_name))
    desc = _wait_stream_status(firehose, stream_name, {"ACTIVE"}, _ACTIVE_BUDGET_S)
    destination_id = desc["Destinations"][0]["DestinationId"]
    version_before = desc["VersionId"]
    hints_before = desc["Destinations"][0]["ExtendedS3DestinationDescription"]["BufferingHints"]
    assert hints_before == _INITIAL_HINTS, (
        f"stream came up with BufferingHints {hints_before!r}, expected {_INITIAL_HINTS!r}"
    )

    code, message = _expect_error(
        lambda: firehose.update_destination(
            DeliveryStreamName=stream_name,
            CurrentDeliveryStreamVersionId=version_before,
            DestinationId=destination_id,
            ExtendedS3DestinationUpdate={
                "BufferingHints": {"SizeInMBs": 129, "IntervalInSeconds": 60},
            },
        )
    )
    assert code == "ValidationException", f"expected ValidationException, got {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value at "
        "'extendedS3DestinationUpdate.bufferingHints.sizeInMBs' failed to satisfy "
        "constraint: Member must have value less than or equal to 128"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    desc_after_reject = firehose.describe_delivery_stream(DeliveryStreamName=stream_name)[
        "DeliveryStreamDescription"
    ]
    assert desc_after_reject["VersionId"] == version_before, (
        f"VersionId must not change on a rejected UpdateDestination: "
        f"was {version_before!r}, now {desc_after_reject['VersionId']!r}"
    )
    hints_after_reject = desc_after_reject["Destinations"][0]["ExtendedS3DestinationDescription"][
        "BufferingHints"
    ]
    assert hints_after_reject == _INITIAL_HINTS, (
        f"BufferingHints changed after a rejected UpdateDestination: "
        f"was {_INITIAL_HINTS!r}, now {hints_after_reject!r}"
    )

    # Positive control: the documented boundary (128) is accepted, using the same
    # (unconsumed) VersionId the rejected call above left in place.
    firehose.update_destination(
        DeliveryStreamName=stream_name,
        CurrentDeliveryStreamVersionId=version_before,
        DestinationId=destination_id,
        ExtendedS3DestinationUpdate={
            "BufferingHints": {"SizeInMBs": 128, "IntervalInSeconds": 60},
        },
    )
    desc_after_accept = _wait_for_version_change(firehose, stream_name, version_before, _UPDATE_BUDGET_S)
    assert desc_after_accept["VersionId"] != version_before, (
        f"accepted UpdateDestination at the boundary never advanced VersionId past {version_before!r}"
    )
    hints_after_accept = desc_after_accept["Destinations"][0]["ExtendedS3DestinationDescription"][
        "BufferingHints"
    ]
    assert hints_after_accept == {"SizeInMBs": 128, "IntervalInSeconds": 60}, (
        f"the accepted boundary value must round-trip verbatim, got {hints_after_accept!r}"
    )


def _expect_error(fn):
    """Call fn(), which must fail; return (code, message). An unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _bucket_and_role(ctx) -> tuple[str, str]:
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-fh-ud-bkt-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _cleanup_bucket():
        objs = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if objs:
            s3.delete_objects(
                Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in objs]}
            )
        try:
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_cleanup_bucket)
    bucket_arn = f"arn:aws:s3:::{bucket}"

    role_name = ctx.unique_name("sim2real-fh-ud-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "firehose.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="behavioral check role",
    )
    role_arn = role["Role"]["Arn"]

    def _cleanup_role():
        try:
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup_role)

    policy_name = f"{role_name}-s3-access"
    policy_doc = {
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
    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(policy_doc)
    )

    def _cleanup_policy():
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup_policy)
    return bucket_arn, role_arn


def _create_stream_retrying(ctx, firehose, *, timeout_s: float = _CREATE_BUDGET_S, **kwargs) -> None:
    """Retry CreateDeliveryStream past the exact transient InvalidArgumentException a
    freshly created, not-yet-propagated delivery role produces. Raises on exhaustion."""
    role_arn = kwargs["ExtendedS3DestinationConfiguration"]["RoleARN"]
    stream_name = kwargs["DeliveryStreamName"]
    transient_message = (
        f"Firehose is unable to assume role {role_arn}. Please check the role provided."
    )
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            firehose.create_delivery_stream(**kwargs)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            message = exc.response["Error"].get("Message")
            if (
                code == "InvalidArgumentException"
                and message == transient_message
                and time.monotonic() < deadline
            ):
                time.sleep(5.0)
                continue
            raise AssertionError(
                f"CreateDeliveryStream({stream_name!r}) failed with {code!r}: {message!r}"
            ) from exc


def _wait_stream_status(firehose, name: str, target_statuses: set[str], timeout_s: float) -> dict:
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status in target_statuses:
            return desc
        time.sleep(3.0)
    raise AssertionError(f"stream {name!r} never reached {target_statuses}, last status {status!r}")


def _wait_for_version_change(firehose, name: str, old_version: str, timeout_s: float) -> dict:
    deadline = time.monotonic() + timeout_s
    desc = None
    while time.monotonic() < deadline:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["VersionId"] != old_version and desc["DeliveryStreamStatus"] == "ACTIVE":
            return desc
        time.sleep(3.0)
    raise AssertionError(
        f"stream {name!r} VersionId never advanced past {old_version!r} within {timeout_s}s "
        f"(last description {desc!r})"
    )


def _force_delete_stream(firehose, name: str, timeout_s: float = 300.0) -> None:
    """Delete the stream and wait until Describe answers ResourceNotFoundException, so the role
    and bucket it delivers with are removed only after the stream is gone."""
    try:
        firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    status = None
    while True:
        try:
            status = firehose.describe_delivery_stream(DeliveryStreamName=name)[
                "DeliveryStreamDescription"
            ]["DeliveryStreamStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"stream {name!r} still present {timeout_s}s after delete, status {status!r}"
            )
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
