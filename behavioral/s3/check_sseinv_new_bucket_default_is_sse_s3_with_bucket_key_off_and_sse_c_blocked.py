"""sseinv-new-bucket-default-is-sse-s3-with-bucket-key-off-and-sse-c-blocked."""

from __future__ import annotations

import sys

from behavioral_harness import tags

CHECK = "sseinv-new-bucket-default-is-sse-s3-with-bucket-key-off-and-sse-c-blocked"
GROUP = "default-encryption"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An unconfigured bucket reports one rule (AES256, BucketKeyEnabled false, SSE-C blocked),
    and its objects are AES256 with no KMS fields on PutObject or HeadObject.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-encryption-faq.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-dflt-"))

    rule = _default_rule(s3, bucket)
    assert rule["ApplyServerSideEncryptionByDefault"] == {"SSEAlgorithm": "AES256"}, (
        f"an unconfigured bucket must default to SSE-S3 with no key id, got {rule!r}"
    )
    assert rule.get("BucketKeyEnabled") is False, f"BucketKeyEnabled: {rule!r}"
    blocked = (rule.get("BlockedEncryptionTypes") or {}).get("EncryptionType")
    assert blocked == ["SSE-C"], f"a new bucket blocks SSE-C by default, got {blocked!r}"

    put = s3.put_object(Bucket=bucket, Key="o.txt", Body=b"x")
    head = s3.head_object(Bucket=bucket, Key="o.txt")
    for resp, what in ((put, "PutObject"), (head, "HeadObject")):
        assert resp.get("ServerSideEncryption") == "AES256", f"{what} reported {resp!r}"
        leaked = sorted(k for k in ("SSEKMSKeyId", "BucketKeyEnabled") if k in resp)
        assert leaked == [], f"{what} on an SSE-S3 object carries KMS fields {leaked!r}"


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


def _default_rule(s3, bucket: str) -> dict:
    """The bucket's single default-encryption rule, asserting there is exactly one."""
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"{bucket} reports {len(rules)} default-encryption rules: {rules!r}"
    return rules[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
