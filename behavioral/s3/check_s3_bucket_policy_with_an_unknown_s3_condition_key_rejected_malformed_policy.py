"""s3-bucket-policy-with-an-unknown-s3-condition-key-rejected-malformed-policy."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "s3-bucket-policy-with-an-unknown-s3-condition-key-rejected-malformed-policy"
GROUP = "bucket-policy"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket policy whose condition names an s3: key that does not exist is refused MalformedPolicy
    and leaves the stored policy untouched; the same statement with the real key is accepted.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, "sim2real-polkey-")
    base = _tls_deny_policy(bucket)
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(base))
    before = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert before == base, f"the TLS-deny policy must read back as written; got {before!r}"

    typo = _with_sse_deny(base, bucket, "s3:x-amz-server-side-encryption-algorithm")
    got = _rejection(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(typo)))
    assert got == ("MalformedPolicy", "Policy has an invalid condition key"), (
        f"a condition on an s3: key that does not exist must be refused MalformedPolicy; got {got!r}"
    )
    after = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert after == base, f"the refused put must leave the stored policy unchanged; got {after!r}"

    fixed = _with_sse_deny(base, bucket, "s3:x-amz-server-side-encryption")
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(fixed))
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored == fixed, f"the statement with the real condition key must be stored; got {stored!r}"


def _tls_deny_policy(bucket: str) -> dict:
    """One statement denying every request that does not arrive over TLS."""
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "DenyNonTls", "Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}


def _with_sse_deny(base: dict, bucket: str, key: str) -> dict:
    """`base` plus a statement denying PutObject unless condition key `key` equals AES256."""
    return {**base, "Statement": base["Statement"] + [{
        "Sid": "DenyUnencryptedPut", "Effect": "Deny", "Principal": {"AWS": "*"},
        "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringNotEquals": {key: "AES256"}}}]}


def _new_bucket(ctx, prefix: str, region: str | None = None, **create_kw) -> str:
    """A uniquely-named, tagged bucket whose version-aware teardown is registered at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if region != "us-east-1" and "CreateBucketConfiguration" not in params:
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raises unless already gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise



def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
