"""s3-itc-copy-in-place-moves-an-object-into-and-out-of-intelligent-tiering."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-itc-copy-in-place-moves-an-object-into-and-out-of-intelligent-tiering"
GROUP = "itc-object-storage-class"
SERVICES = ["s3"]

_KEY = "documents/report.txt"
_BODY = b"quarterly report, moved between storage classes in place"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyObject onto itself with StorageClass INTELLIGENT_TIERING moves an existing object into the class.

    The bytes and ETag survive and stay readable at once, and a second in-place copy to STANDARD moves it
    back, which Head reports by omitting StorageClass.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-cpy-")
    put = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)
    before = s3.head_object(Bucket=bucket, Key=_KEY)
    assert "StorageClass" not in before, (
        f"a default PUT lands in STANDARD, which Head omits; got {before.get('StorageClass')!r}"
    )

    source = {"Bucket": bucket, "Key": _KEY}
    s3.copy_object(Bucket=bucket, Key=_KEY, CopySource=source, StorageClass="INTELLIGENT_TIERING")
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert (head.get("StorageClass"), head["ETag"], head["ContentLength"]) == (
        "INTELLIGENT_TIERING", put["ETag"], len(_BODY)), (
        f"after the in-place copy Head must report INTELLIGENT_TIERING with the original ETag and size "
        f"{(put['ETag'], len(_BODY))!r}; got {(head.get('StorageClass'), head['ETag'], head['ContentLength'])!r}"
    )
    got = s3.get_object(Bucket=bucket, Key=_KEY)
    data = got["Body"].read()
    assert (data, got.get("StorageClass")) == (_BODY, "INTELLIGENT_TIERING"), (
        f"the moved object must stay readable with its bytes; got {(data, got.get('StorageClass'))!r}"
    )
    listed = {o["Key"]: o["StorageClass"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents") or []}
    assert listed == {_KEY: "INTELLIGENT_TIERING"}, f"ListObjectsV2 must name the new class; got {listed!r}"

    s3.copy_object(Bucket=bucket, Key=_KEY, CopySource=source, StorageClass="STANDARD")
    back = s3.head_object(Bucket=bucket, Key=_KEY)
    assert "StorageClass" not in back, (
        f"an in-place copy to STANDARD must move it back, which Head reports by omission; got "
        f"{back.get('StorageClass')!r}"
    )
    listed = {o["Key"]: o["StorageClass"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents") or []}
    assert listed == {_KEY: "STANDARD"}, f"ListObjectsV2 must name STANDARD again; got {listed!r}"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket rejects a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return name


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket.
    """
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} version(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
