"""describe-stream-returns-each-member-create-stream-set."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-stream-returns-each-member-create-stream-set"
GROUP = "relation"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_versioned_bucket(s3, bucket: str) -> None:
    """Delete every object version and marker in ``bucket``, then the bucket."""
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    doomed = [
        {"Key": v["Key"], "VersionId": v["VersionId"]}
        for page in pages
        for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
    ]
    if doomed:
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors", [])
        if errors:
            raise AssertionError(f"DeleteObjects left {len(errors)} version(s): {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str, inline: str) -> None:
    """Remove the inline policy and then the role."""
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=inline)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _create_stream(iot, request: dict) -> dict:
    """CreateStream, retried while a new role is not yet assumable by AWS IoT."""
    for attempt in range(10):
        try:
            return iot.create_stream(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeStream returns the streamId, description, roleArn and every file (fileId, bucket,
    key and object version) exactly as CreateStream set them, at stream version 1.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CreateStream.html
    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DescribeStream.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    iot = ctx.client("iot")

    bucket = ctx.unique_name("sim2real-strm-rel-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_versioned_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    versions = {}
    for key in ("firmware/app.bin", "firmware/boot.bin"):
        put = s3.put_object(Bucket=bucket, Key=key, Body=f"image {key}".encode())
        assert re.fullmatch(r"[A-Za-z0-9._-]{16,1024}", put.get("VersionId") or ""), (
            f"PutObject into a versioned bucket returned VersionId {put.get('VersionId')!r}"
        )
        versions[key] = put["VersionId"]

    role = ctx.unique_name("sim2real-strm-rel-role-")
    inline = "read-stream-objects"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, inline), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=inline, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }))

    stream_id = ctx.unique_name("sim2real-strm-rel-")
    description = f"two firmware images for {stream_id}"
    files = [
        {"fileId": 7, "s3Location": {"bucket": bucket, "key": "firmware/app.bin",
                                     "version": versions["firmware/app.bin"]}},
        {"fileId": 3, "s3Location": {"bucket": bucket, "key": "firmware/boot.bin",
                                     "version": versions["firmware/boot.bin"]}},
    ]
    created = _create_stream(iot, {
        "streamId": stream_id, "description": description, "files": files,
        "roleArn": role_arn, "tags": [{"Key": "sim2real", "Value": CHECK}],
    })
    ctx.on_cleanup(_teardown(lambda: iot.delete_stream(streamId=stream_id),
                             "ResourceNotFoundException"))
    assert created["streamId"] == stream_id, f"CreateStream answered streamId {created['streamId']!r}"
    want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:stream/{stream_id}"
    assert created["streamArn"] == want_arn, (
        f"CreateStream answered streamArn {created.get('streamArn')!r}, expected {want_arn!r}"
    )

    info = iot.describe_stream(streamId=stream_id)["streamInfo"]
    assert info["streamId"] == stream_id, f"streamId read back as {info.get('streamId')!r}"
    assert info["streamArn"] == created["streamArn"], (
        f"streamArn read back differs from the one CreateStream returned: {info.get('streamArn')!r}"
    )
    assert info["description"] == description, (
        f"description read back as {info.get('description')!r}, expected {description!r}"
    )
    assert info["roleArn"] == role_arn, "roleArn read back differs from the role passed to CreateStream"
    assert info["streamVersion"] == 1, f"a new stream reads back at version {info.get('streamVersion')!r}"
    got_files = sorted(
        ((f["fileId"], f["s3Location"]["bucket"] == bucket, f["s3Location"]["key"],
          f["s3Location"].get("version") == versions.get(f["s3Location"]["key"]))
         for f in info["files"]),
    )
    want_files = [(3, True, "firmware/boot.bin", True), (7, True, "firmware/app.bin", True)]
    assert got_files == want_files, (
        f"files read back as (fileId, own bucket, key, same version) {got_files!r}, "
        f"expected {want_files!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
