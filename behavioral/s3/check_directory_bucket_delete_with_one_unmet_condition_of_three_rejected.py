"""directory-bucket-delete-with-one-unmet-condition-of-three-rejected."""
from __future__ import annotations

from datetime import timedelta

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-with-one-unmet-condition-of-three-rejected"
GROUP = "conditional-deletes"
SERVICES = ["s3"]

# The bucket name embeds an AZ ID where S3 Express One Zone runs in the Region.
_ZONE_ID = {"us-east-1": "use1-az5", "us-east-2": "use2-az2", "us-west-2": "usw2-az3"}
_UNMET = "At least one of the pre-conditions you specified did not hold"


def _error_triple(call):
    """(code, status, message) for a refused call; an accepted call raises with its reply."""
    try:
        reply = call()
    except ClientError as exc:
        e = exc.response.get("Error", {})
        return e.get("Code"), exc.response["ResponseMetadata"]["HTTPStatusCode"], e.get("Message")
    raise AssertionError(f"the delete with an unmet condition was accepted: {reply!r}")


def _purge(control, data, bucket: str) -> None:
    """Delete the objects left behind and the directory bucket; raise on anything but NoSuchBucket."""
    try:
        pages = data.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for obj in [o for p in pages for o in p.get("Contents", [])]:
            data.delete_object(Bucket=bucket, Key=obj["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Directory-bucket DeleteObject combines If-Match, size and Last-Modified conditions: with any
    one of the three unmet and the other two met it is refused with 412; with all three met it deletes.
    """
    zone = _ZONE_ID.get(ctx.region)
    if zone is None:
        raise AssertionError(f"no S3 Express One Zone AZ ID is known here for region {ctx.region!r}")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-c3del-')}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda: _purge(control, data, bucket))

    key = "images/thumb-01.raw"
    first = b"\x00\x01\x02 first revision"
    second = b"\x00\x01\x02 second revision"
    old_etag = data.put_object(Bucket=bucket, Key=key, Body=first)["ETag"]
    new_etag = data.put_object(Bucket=bucket, Key=key, Body=second)["ETag"]
    assert new_etag != old_etag, f"overwriting the object kept its ETag {new_etag!r}"
    current = data.head_object(Bucket=bucket, Key=key)
    assert current["ETag"] == new_etag, f"HeadObject ETag {current['ETag']!r}, expected {new_etag!r}"

    modified = current["LastModified"]
    cases = [
        ("If-Match named the overwritten ETag", {"IfMatch": old_etag, "IfMatchSize": len(second),
                                                  "IfMatchLastModifiedTime": modified}),
        ("x-amz-if-match-size was one byte short", {"IfMatch": new_etag, "IfMatchSize": len(second) - 1,
                                                    "IfMatchLastModifiedTime": modified}),
        ("x-amz-if-match-last-modified-time was a minute late", {
            "IfMatch": new_etag, "IfMatchSize": len(second),
            "IfMatchLastModifiedTime": modified + timedelta(minutes=1)}),
    ]
    for what, conditions in cases:
        got = _error_triple(lambda c=conditions: data.delete_object(Bucket=bucket, Key=key, **c))
        assert got == ("PreconditionFailed", 412, _UNMET), (
            f"a delete whose other two conditions matched but whose {what} answered {got!r}, "
            f"expected ('PreconditionFailed', 412, {_UNMET!r})"
        )
        body = data.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert body == second, f"after the refused delete ({what}) the object reads {body!r}, expected {second!r}"

    ok = data.delete_object(
        Bucket=bucket,
        Key=key,
        IfMatch=new_etag,
        IfMatchSize=len(second),
        IfMatchLastModifiedTime=modified,
    )
    assert ok["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"the delete with all three conditions met answered {ok['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    left = [o["Key"] for o in data.list_objects_v2(Bucket=bucket).get("Contents", [])]
    assert left == [], f"the bucket still lists {left!r} after the fully matched delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
