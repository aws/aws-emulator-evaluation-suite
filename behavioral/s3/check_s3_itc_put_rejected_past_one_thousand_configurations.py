"""s3-itc-put-rejected-past-one-thousand-configurations."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-itc-put-rejected-past-one-thousand-configurations"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]

_LIMIT_MESSAGE = "You have attempted to create more configurations than the 1000 allowed."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The 1001st configuration on a bucket is TooManyConfigurations (400); re-putting an existing Id is not.

    A bucket holds at most 1000 Intelligent-Tiering configurations, counting distinct Ids rather
    than Put calls.
    """
    from concurrent.futures import ThreadPoolExecutor

    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-max-")
    tier = [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]

    def put(i: int) -> None:
        cid = f"c{i:04d}"
        _put(s3, bucket, {"Id": cid, "Status": "Enabled", "Tierings": tier})

    # boto3 clients are thread-safe; eight writers bring 1000 Puts to ~20 s.
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(put, range(1000)))
    assert _count(s3, bucket) == 1000, "all 1000 configurations must be stored before the limit is probed"

    code, status, message = _error(lambda: _put(s3, bucket, {"Id": "c1000", "Status": "Enabled", "Tierings": tier}))
    assert code == "TooManyConfigurations", f"the 1001st Id must be TooManyConfigurations; got {code!r}"
    assert status == 400, f"TooManyConfigurations must carry HTTP 400; got {status!r}"
    assert message == _LIMIT_MESSAGE, f"TooManyConfigurations must carry the limit message; got {message!r}"

    replaced = {"Id": "c0000", "Status": "Disabled", "Tierings": tier}
    _put(s3, bucket, replaced)  # the positive control: a replace at the limit is accepted
    got = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id="c0000")["IntelligentTieringConfiguration"]
    assert got == replaced, f"a replace at the limit must be stored; got {got!r}"
    assert _count(s3, bucket) == 1000, "the refused Id must not have been stored"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _put(s3, bucket: str, config: dict) -> None:
    """PutBucketIntelligentTieringConfiguration with the query Id taken from the document."""
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config["Id"], IntelligentTieringConfiguration=config)


def _error(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) fn() raises. Raises when the call SUCCEEDS: real AWS refuses it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _count(s3, bucket: str) -> int:
    """Every configuration on the bucket, following NextContinuationToken (pages hold 100)."""
    total, kwargs = 0, {}
    while True:
        resp = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket, **kwargs)
        total += len(resp.get("IntelligentTieringConfigurationList") or [])
        if not resp.get("IsTruncated"):
            return total
        kwargs = {"ContinuationToken": resp["NextContinuationToken"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
