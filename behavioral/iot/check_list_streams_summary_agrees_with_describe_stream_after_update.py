"""list-streams-summary-agrees-with-describe-stream-after-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-streams-summary-agrees-with-describe-stream-after-update"
GROUP = "streams"
SERVICES = ["iot"]

_TAG = {"Key": "sim2real", "Value": "list-streams-summary-agrees-with-describe-stream"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _with_role_retry(fn, attempts: int = 8):
    """Run ``fn``; a role IAM has not yet propagated to IoT is retried with backoff."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _summary(iot, stream_id: str):
    for page in iot.get_paginator("list_streams").paginate():
        for item in page["streams"]:
            if item["streamId"] == stream_id:
                return item
    return None


def _poll_summary(iot, stream_id: str, want_version: int, budget_s: float = 60.0):
    """The ListStreams item for ``stream_id`` once it carries ``want_version``."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = _summary(iot, stream_id)
        if last is not None and last.get("streamVersion") == want_version:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListStreams never showed stream version {want_version} in {budget_s}s; last item {last!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stream's ListStreams item agrees with DescribeStream on ARN, id and version, carries no
    description, and both follow an UpdateStream that advances the version by one.
    """
    iot = ctx.client("iot")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-iotstream-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_object(Bucket=bucket, Key="part-a.bin", Body=b"stream file a")
    s3.put_object(Bucket=bucket, Key="part-b.bin", Body=b"stream file b")

    role = ctx.unique_name("sim2real-iotstream-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-stream-files",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                           "Resource": f"arn:aws:s3:::{bucket}/*"}],
        }),
    )

    stream_id = ctx.unique_name("sim2real-stream-")
    first_desc = "firmware bundle, first cut"
    created = _with_role_retry(lambda: iot.create_stream(
        streamId=stream_id,
        description=first_desc,
        files=[{"fileId": 0, "s3Location": {"bucket": bucket, "key": "part-a.bin"}}],
        roleArn=role_arn,
        tags=[_TAG],
    ))
    ctx.on_cleanup(_teardown(lambda: iot.delete_stream(streamId=stream_id), "ResourceNotFoundException"))
    assert created["streamId"] == stream_id, f"CreateStream answered streamId {created['streamId']!r}"
    assert created["description"] == first_desc, f"CreateStream answered {created['description']!r}"
    first_version = created["streamVersion"]

    second_desc = "firmware bundle, second cut"
    updated = _with_role_retry(lambda: iot.update_stream(
        streamId=stream_id,
        description=second_desc,
        files=[
            {"fileId": 0, "s3Location": {"bucket": bucket, "key": "part-a.bin"}},
            {"fileId": 1, "s3Location": {"bucket": bucket, "key": "part-b.bin"}},
        ],
        roleArn=role_arn,
    ))
    assert updated["streamVersion"] == first_version + 1, (
        f"UpdateStream moved the version from {first_version!r} to {updated['streamVersion']!r}, "
        f"expected {first_version + 1!r}"
    )

    item = _poll_summary(iot, stream_id, updated["streamVersion"])
    info = iot.describe_stream(streamId=stream_id)["streamInfo"]

    for member in ("streamArn", "streamId", "streamVersion"):
        assert item.get(member) == info.get(member), (
            f"ListStreams {member}={item.get(member)!r} but DescribeStream {member}={info.get(member)!r}"
        )
    # ListStreams carries no description, though the summary shape declares one.
    assert sorted(item) == ["streamArn", "streamId", "streamVersion"], (
        f"ListStreams item carries members {sorted(item)!r}"
    )
    assert info["description"] == second_desc, f"DescribeStream description is {info['description']!r}"
    assert info["streamArn"] == created["streamArn"], (
        f"the stream ARN changed across the update: {created['streamArn']!r} -> {info['streamArn']!r}"
    )
    want_suffix = f":{ctx.region}:{ctx.account}:stream/{stream_id}"
    assert info["streamArn"].endswith(want_suffix), (
        f"stream ARN {info['streamArn']!r} does not end with the region, account and stream id"
    )
    file_ids = sorted(f["fileId"] for f in info["files"])
    assert file_ids == [0, 1], f"DescribeStream lists file ids {file_ids!r} after the update"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
