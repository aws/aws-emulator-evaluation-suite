"""block-public-policy-public-grant-rejected-oac-scoped-grant-accepted."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "block-public-policy-public-grant-rejected-oac-scoped-grant-accepted"
GROUP = "bucket-policy"
SERVICES = ["s3"]

#: The two tenant keyspaces and the bytes they are seeded with.
TENANTS = ("onyx-test", "demo-tenant")
INDEX_HTML = b"""<!DOCTYPE html>
<html><head><title>Tenant Application</title></head>
<body><h1>Welcome</h1><script src="app.js"></script></body>
</html>"""
APP_JS = b'console.log("Tenant application loaded");'


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c7")
def run(ctx) -> None:
    """With BlockPublicPolicy on, an anonymous-read grant is refused and leaves the stored policy
    unchanged, while a CloudFront grant scoped by AWS:SourceArn is accepted and reads as non-public.
    """
    s3 = ctx.client("s3")
    bucket = _tenant_services_bucket(ctx, s3, "sim2real-cfmt-bpp-")
    base = _ssl_deny_policy(bucket)

    public = {**base, "Statement": base["Statement"] + [{
        "Sid": "AnonymousRead", "Effect": "Allow", "Principal": "*",
        "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    code, message = _rejection(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(public)))
    assert code == "AccessDenied", (
        f"a public grant under BlockPublicPolicy was refused with {code!r}, expected 'AccessDenied'"
    )
    assert message == (
        f"User: {caller_arn} is not authorized to perform: s3:PutBucketPolicy on resource: "
        f"\"arn:aws:s3:::{bucket}\" because public policies are prevented by the "
        f"BlockPublicPolicy setting in S3 Block Public Access."
    ), f"the BlockPublicPolicy refusal must name the caller, the action and the setting; got {message!r}"
    unchanged = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert unchanged == base, f"the refused put changed the stored policy to {unchanged!r}"

    # The distribution is never created: S3 does not resolve SourceArn, which only scopes the grant.
    distribution_arn = f"arn:aws:cloudfront::{ctx.account}:distribution/EDFDVBD6EXAMPLE"
    grant = {
        "Sid": "AllowCloudFrontServicePrincipal", "Effect": "Allow",
        "Principal": {"Service": "cloudfront.amazonaws.com"},
        "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"AWS:SourceArn": distribution_arn}},
    }
    fixed = {**base, "Statement": base["Statement"] + [grant]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(fixed))
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored == fixed, f"the OAC-scoped grant reads back as {stored!r}"
    status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
    assert status == {"IsPublic": False}, (
        f"a grant scoped to one distribution's ARN reads as {status!r}, expected non-public"
    )


def _poll_until(probe, predicate, *, timeout_s, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return it, or fail naming the last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s (last: {last!r})")


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _ssl_deny_policy(bucket: str) -> dict:
    """The estate's bucket policy: one statement denying every non-TLS request, nothing else."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyNonSSL",
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }


def _tenant_services_bucket(ctx, s3, prefix: str) -> str:
    """The estate's tenant-services bucket: versioned, SSE-S3, all four public-access blocks on,
    and the SSL-deny policy — with the paginated version-aware teardown registered first."""
    bucket = ctx.unique_name(prefix).lower()
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(_ssl_deny_policy(bucket)))
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket. Raises on any failure but NoSuchBucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"bucket {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"bucket {bucket}: {type(exc).__name__}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
