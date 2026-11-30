"""sseinv-nonexistent-default-key-accepted-at-config-then-put-object-rejected."""

from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "sseinv-nonexistent-default-key-accepted-at-config-then-put-object-rejected"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]


@tags("axis:rejection", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A default naming an alias that does not exist is ACCEPTED, then every write is refused by
    KMS naming the alias (not a key) as not found -- while the same bucket, re-pointed at the
    AWS-managed key, accepts the write.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-nokey-"))
    ghost_alias = "alias/" + ctx.unique_name("sim2real-sseinv-ghost-")

    _set_default(s3, bucket, "aws:kms", ghost_alias)
    stored = _default_rule(s3, bucket)["ApplyServerSideEncryptionByDefault"]
    assert stored.get("KMSMasterKeyID") == ghost_alias, (
        f"the rule was accepted and must round-trip the reference it was given, got {stored!r}"
    )

    code, message = _rejected(lambda: s3.put_object(Bucket=bucket, Key="refused.txt", Body=b"x"))
    assert code == "KMS.NotFoundException", (
        f"a write under a default naming a nonexistent alias must fail KMS.NotFoundException, "
        f"got {code!r}"
    )
    expected_message = f"Alias arn:aws:kms:{ctx.region}:{ctx.account}:{ghost_alias} is not found."
    assert message == expected_message, (
        f"the nonexistent-alias default refusal message is {message!r}, expected "
        f"{expected_message!r}"
    )
    assert _list_keys(s3, bucket) == [], "the refused write left an object behind"

    # positive control: the same bucket, re-pointed at the AWS-managed key, accepts the write
    _set_default(s3, bucket, "aws:kms")
    s3.put_object(Bucket=bucket, Key="accepted.txt", Body=b"y")
    head = s3.head_object(Bucket=bucket, Key="accepted.txt")
    assert head.get("ServerSideEncryption") == "aws:kms", f"control write reported {head!r}"
    assert _list_keys(s3, bucket) == ["accepted.txt"], "the control write did not land"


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
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    s3.delete_bucket(Bucket=bucket)


def _default_rule(s3, bucket: str) -> dict:
    """The bucket's single default-encryption rule, asserting there is exactly one."""
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"{bucket} reports {len(rules)} default-encryption rules: {rules!r}"
    return rules[0]


def _set_default(s3, bucket: str, algorithm: str, key_id: str | None = None,
                 bucket_key: bool | None = None) -> None:
    by_default = {"SSEAlgorithm": algorithm}
    if key_id is not None:
        by_default["KMSMasterKeyID"] = key_id
    rule = {"ApplyServerSideEncryptionByDefault": by_default}
    if bucket_key is not None:
        rule["BucketKeyEnabled"] = bucket_key
    s3.put_bucket_encryption(Bucket=bucket,
                             ServerSideEncryptionConfiguration={"Rules": [rule]})


def _list_keys(s3, bucket: str) -> list[str]:
    """Every key, paginated."""
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _rejected(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises with the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
