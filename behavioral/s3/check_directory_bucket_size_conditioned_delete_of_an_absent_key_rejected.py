"""directory-bucket-size-conditioned-delete-of-an-absent-key-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-size-conditioned-delete-of-an-absent-key-rejected"
GROUP = "conditional-deletes"
SERVICES = ["s3"]

# Zonal resource: one AZ ID per Region where directory buckets are offered.
_AZ_ID = {"us-east-1": "use1-az6", "us-east-2": "use2-az1", "us-west-2": "usw2-az4"}
_MISSING = "The specified key does not exist."


def _keys(data, bucket: str) -> list[str]:
    found = []
    for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        found.extend(item["Key"] for item in page.get("Contents", []))
    return sorted(found)


def _refused_with(call):
    """(Error.Code, status, Error.Message) the call fails with; its success fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"the size-conditioned delete of an absent key was accepted: {reply!r}")


def _empty_and_delete(control, data, bucket: str) -> None:
    """Teardown: delete what is left in the bucket, then the bucket; raise unless already gone."""
    try:
        for key in _keys(data, bucket):
            data.delete_object(Bucket=bucket, Key=key)
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory-bucket DeleteObject carrying x-amz-if-match-size is refused NoSuchKey when the key
    is absent, deleted or never written, while the unconditional delete of that key answers 204.
    """
    zone = _AZ_ID.get(ctx.region)
    if zone is None:
        raise AssertionError(f"no directory-bucket AZ ID is configured for region {ctx.region!r}")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-abdel-')}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda: _empty_and_delete(control, data, bucket))

    kept, doomed, never = "keep/anchor.bin", "tmp/scratch.bin", "tmp/never-written.bin"
    payload = bytes(range(64))
    data.put_object(Bucket=bucket, Key=kept, Body=b"anchor")
    data.put_object(Bucket=bucket, Key=doomed, Body=payload)

    first = data.delete_object(Bucket=bucket, Key=doomed, IfMatchSize=len(payload))
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"the size-matched delete answered {first['ResponseMetadata']['HTTPStatusCode']!r}, expected 204"
    )

    again = _refused_with(
        lambda: data.delete_object(Bucket=bucket, Key=doomed, IfMatchSize=len(payload))
    )
    assert again == ("NoSuchKey", 404, _MISSING), (
        f"repeating the size-conditioned delete on the deleted key answered {again!r}, "
        f"expected ('NoSuchKey', 404, {_MISSING!r})"
    )
    unseen = _refused_with(lambda: data.delete_object(Bucket=bucket, Key=never, IfMatchSize=7))
    assert unseen == ("NoSuchKey", 404, _MISSING), (
        f"a size-conditioned delete of a never-written key answered {unseen!r}, "
        f"expected ('NoSuchKey', 404, {_MISSING!r})"
    )

    # Legal neighbour: without the condition, deleting the absent key is a plain success.
    plain = data.delete_object(Bucket=bucket, Key=never)
    assert plain["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"the unconditional delete of the absent key answered "
        f"{plain['ResponseMetadata']['HTTPStatusCode']!r}, expected 204"
    )

    listed = _keys(data, bucket)
    assert listed == [kept], f"the bucket lists {listed!r}, expected only the untouched {kept!r}"
    anchor = data.get_object(Bucket=bucket, Key=kept)["Body"].read()
    assert anchor == b"anchor", f"the untouched object reads {anchor!r}, expected b'anchor'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
