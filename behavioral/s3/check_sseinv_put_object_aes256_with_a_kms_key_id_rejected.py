"""sseinv-put-object-aes256-with-a-kms-key-id-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-put-object-aes256-with-a-kms-key-id-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]


#: The exact message real AWS returns with this refusal.
_KEY_WITH_AES_MSG = (
    "Server Side Encryption with AWS KMS managed key requires HTTP header "
    "x-amz-server-side-encryption : aws:kms"
)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutObject asking for AES256 while naming a KMS key id is InvalidArgument; nothing is stored,
    while the same body with only the AES256 header lands as an SSE-S3 object.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-hdrmix-"))

    code, message = _error(lambda: s3.put_object(
        Bucket=bucket, Key="refused.txt", Body=b"x",
        ServerSideEncryption="AES256", SSEKMSKeyId="alias/aws/s3",
    ))
    assert code == "InvalidArgument", (
        f"AES256 with an SSEKMSKeyId must be InvalidArgument, got {code!r}"
    )
    assert message == _KEY_WITH_AES_MSG, (
        f"the InvalidArgument refusal must carry the exact message {_KEY_WITH_AES_MSG!r}; "
        f"got {message!r}"
    )
    assert _list_keys(s3, bucket) == [], "the refused write left an object behind"

    s3.put_object(Bucket=bucket, Key="accepted.txt", Body=b"y", ServerSideEncryption="AES256")
    head = s3.head_object(Bucket=bucket, Key="accepted.txt")
    assert head.get("ServerSideEncryption") == "AES256", f"the control write reported {head!r}"
    listed = _list_keys(s3, bucket)
    assert listed == ["accepted.txt"], f"the bucket lists {listed!r}"


def _make_bucket(ctx, name: str, region: str | None = None) -> str:
    """Create a bucket in `region` (default: the target's) and register its teardown at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    kwargs = {"Bucket": name}
    # us-east-1 literal: the one region whose CreateBucket must carry NO LocationConstraint
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _list_keys(s3, bucket: str) -> list[str]:
    """Every key, paginated."""
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
