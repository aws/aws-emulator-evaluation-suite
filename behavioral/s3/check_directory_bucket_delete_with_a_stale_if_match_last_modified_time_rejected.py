"""directory-bucket-delete-with-a-stale-if-match-last-modified-time-rejected."""
from __future__ import annotations

from datetime import timedelta

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-with-a-stale-if-match-last-modified-time-rejected"
GROUP = "conditional-deletes"
SERVICES = ["s3"]

# A directory bucket lives in one Availability Zone, named by an AZ ID that offers S3 Express One Zone.
_ZONE_FOR_REGION = {"us-east-1": "use1-az5", "us-east-2": "use2-az2", "us-west-2": "usw2-az3"}
_NOT_HELD = "At least one of the pre-conditions you specified did not hold"


def _rejected(call):
    """Return (Error.Code, status, Error.Message) of the refused call; raise if it was accepted."""
    try:
        reply = call()
    except ClientError as exc:
        return (
            exc.response.get("Error", {}).get("Code"),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response.get("Error", {}).get("Message"),
        )
    raise AssertionError(f"expected a 412 refusal, the delete was accepted: {reply!r}")


def _exists(s3, bucket: str, key: str) -> bool:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
            return False
        raise
    return True


def _remove_bucket(control, data, bucket: str) -> None:
    """Empty and delete the directory bucket; any error but NoSuchBucket propagates."""
    try:
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                data.delete_object(Bucket=bucket, Key=item["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory-bucket DeleteObject whose x-amz-if-match-last-modified-time is not the object's
    Last-Modified, earlier or later, is refused with 412, leaving the object; the exact timestamp deletes it.
    """
    zone = _ZONE_FOR_REGION.get(ctx.region)
    if zone is None:
        raise AssertionError(f"region {ctx.region!r} has no S3 Express One Zone AZ ID in this check")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")

    bucket = f"{ctx.unique_name('sim2real-mtdel-')}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda: _remove_bucket(control, data, bucket))

    key = "ledger/entry-0001.json"
    content = b'{"entry": 1, "amount": "12.50"}'
    put = data.put_object(Bucket=bucket, Key=key, Body=content)
    meta = data.head_object(Bucket=bucket, Key=key)
    modified = meta["LastModified"]
    for label, offset in (("before", -1), ("after", 1)):
        shifted = modified + timedelta(minutes=offset)
        got = _rejected(
            lambda t=shifted: data.delete_object(Bucket=bucket, Key=key, IfMatchLastModifiedTime=t)
        )
        assert got == ("PreconditionFailed", 412, _NOT_HELD), (
            f"a delete conditioned on a Last-Modified one minute {label} the object's answered {got!r}, "
            f"expected ('PreconditionFailed', 412, {_NOT_HELD!r})"
        )
        survivor = data.head_object(Bucket=bucket, Key=key)
        assert survivor["ETag"] == put["ETag"], (
            f"after the refused delete (one minute {label}) the object's ETag is {survivor['ETag']!r}, "
            f"expected the written {put['ETag']!r}"
        )
        assert survivor["LastModified"] == modified, (
            f"the refused delete (one minute {label}) moved Last-Modified from {modified!r} to "
            f"{survivor['LastModified']!r}"
        )

    removed = data.delete_object(Bucket=bucket, Key=key, IfMatchLastModifiedTime=modified)
    code = removed["ResponseMetadata"]["HTTPStatusCode"]
    assert code == 204, f"the delete conditioned on the exact Last-Modified answered {code!r}, expected 204"
    assert not _exists(data, bucket, key), "the object is still readable after the matching conditional delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
