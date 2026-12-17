"""update-destination-splunk-backup-mode-all-events-to-failed-only-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-splunk-backup-mode-all-events-to-failed-only-rejected"
GROUP = "destination-update"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}
# A documentation-range collector address: the stream is never sent a record, so nothing dials it.
_HEC = "https://192.0.2.44:8088"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _backup_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fhsplk-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    return bucket


def _service_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-fhsplk-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    backup = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="backup", PolicyDocument=json.dumps(backup))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="backup"), "NoSuchEntity"))
    return arn


def _remove_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name} still described 240 s after its delete")


def _splunk_stream(ctx, fh, name: str, role_arn: str, bucket: str) -> None:
    """Create the Splunk stream, retrying while the new role is not yet assumable."""
    config = {
        "HECEndpoint": _HEC,
        "HECEndpointType": "Raw",
        "HECToken": "1b4e28ba-2fa1-11d2-883f-0016d3cca427",
        "S3BackupMode": "FailedEventsOnly",
        "S3Configuration": {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}"},
    }
    for attempt in range(10):
        try:
            fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                      SplunkDestinationConfiguration=config, Tags=[_TAG])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _remove_stream(fh, name), "ResourceNotFoundException"))


def _poll(fh, name: str, ready, what: str) -> dict:
    deadline = time.monotonic() + 300
    last = None
    while time.monotonic() < deadline:
        last = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if ready(last):
            return last
        time.sleep(2)
    raise AssertionError(f"{what} not reached within 300 s; last description {last!r}")


def _mode(desc: dict) -> str:
    return desc["Destinations"][0]["SplunkDestinationDescription"]["S3BackupMode"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Splunk destination's S3BackupMode moves from FailedEventsOnly to AllEvents, but the move
    back is refused and leaves AllEvents and the stream version in place.
    """
    fh = ctx.client("firehose")
    bucket = _backup_bucket(ctx)
    role_arn = _service_role(ctx, bucket)
    name = ctx.unique_name("sim2real-fhsplk-")

    _splunk_stream(ctx, fh, name, role_arn, bucket)
    created = _poll(fh, name, lambda d: d["DeliveryStreamStatus"] == "ACTIVE", "stream ACTIVE")
    assert _mode(created) == "FailedEventsOnly", f"created with backup mode {_mode(created)!r}"
    dest_id = created["Destinations"][0]["DestinationId"]

    fh.update_destination(
        DeliveryStreamName=name, CurrentDeliveryStreamVersionId=created["VersionId"],
        DestinationId=dest_id, SplunkDestinationUpdate={"S3BackupMode": "AllEvents"},
    )
    widened_version = str(int(created["VersionId"]) + 1)
    widened = _poll(
        fh, name,
        lambda d: d["VersionId"] == widened_version and d["DeliveryStreamStatus"] == "ACTIVE",
        f"VersionId {widened_version}",
    )
    assert _mode(widened) == "AllEvents", (
        f"the update to AllEvents left backup mode {_mode(widened)!r}"
    )

    code, message = _refusal(lambda: fh.update_destination(
        DeliveryStreamName=name, CurrentDeliveryStreamVersionId=widened_version,
        DestinationId=dest_id, SplunkDestinationUpdate={"S3BackupMode": "FailedEventsOnly"},
    ))
    assert (code, message) == (
        "InvalidArgumentException", "Disabling S3 backup is not currently supported."
    ), (
        f"narrowing the backup mode answered {(code, message)!r}"
    )

    after = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
    assert after["VersionId"] == widened_version, (
        f"the refused update moved VersionId from {widened_version!r} to {after['VersionId']!r}"
    )
    assert _mode(after) == "AllEvents", f"the refused update changed the mode to {_mode(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
