"""s3-csvcols-hardened-bucket-versioning-encryption-and-bpa-round-trip."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-hardened-bucket-versioning-encryption-and-bpa-round-trip"
GROUP = "config-round-trip"
SERVICES = ["s3"]


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """The three hardening sub-resources the CSV bucket declares read back as declared, omissions
    included, and encryption and the public-access block stay exactly as declared once versioning
    moves to Suspended -- the one state PutBucketVersioning may legally move to from Enabled.
    """
    s3, bucket = _carve_estate(ctx)

    ver = s3.get_bucket_versioning(Bucket=bucket)
    assert ver.get("Status") == "Enabled", f"versioning must read Enabled; got {ver.get('Status')!r}"
    assert "MFADelete" not in ver, (
        f"MFADelete was never configured, so the key must be absent; got {ver.get('MFADelete')!r}"
    )

    before = _read_encryption_and_bpa(s3, bucket)
    rules = before["rules"]
    assert len(rules) == 1, f"exactly one default-encryption rule was declared; got {rules!r}"
    default = rules[0]["ApplyServerSideEncryptionByDefault"]
    assert default.get("SSEAlgorithm") == "AES256", f"SSE-S3 must read AES256; got {default!r}"
    assert "KMSMasterKeyID" not in default, (
        f"an SSE-S3 rule carries no KMS key id, so the key must be absent; got {default!r}"
    )
    assert rules[0].get("BucketKeyEnabled") is False, (
        f"BucketKeyEnabled was not set, so it must default to False; got {rules[0].get('BucketKeyEnabled')!r}"
    )

    want_bpa = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
    assert before["bpa"] == want_bpa, f"BLOCK_ALL must read all four flags True; got {before['bpa']!r}"

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
    suspended = s3.get_bucket_versioning(Bucket=bucket)
    assert suspended.get("Status") == "Suspended", (
        f"Suspended is the one legal next state from Enabled; got {suspended.get('Status')!r}"
    )
    assert "MFADelete" not in suspended, (
        f"MFADelete was never configured, so the key must stay absent after the transition; "
        f"got {suspended.get('MFADelete')!r}"
    )

    after = _read_encryption_and_bpa(s3, bucket)
    assert after == before, (
        f"suspending versioning must not perturb the encryption or public-access-block "
        f"sub-resources, each written through its own separate API call; before {before!r}, "
        f"after {after!r}"
    )


def _carve_estate(ctx):
    """One hardened bucket: versioned, SSE-S3, block-all public access, SSL-enforced.

    The CDK `s3.Bucket` declares versioning, SSE-S3, BLOCK_ALL and enforceSSL; each becomes the API
    call CloudFormation would have made. Returns (client, bucket).
    """
    import json

    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-scn-csvcols-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because it is the one region whose CreateBucket REJECTS a
    # LocationConstraint; the check itself runs in whatever region the target is.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    )
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
    )
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(_ssl_policy(bucket)))
    return s3, bucket


def _ssl_policy(bucket: str) -> dict:
    """The statement CDK's `enforceSSL: true` synthesises: deny every action over plain HTTP."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }


def _read_encryption_and_bpa(s3, bucket: str) -> dict:
    """The two sub-resources a versioning change must not perturb."""
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    bpa = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    return {"rules": rules, "bpa": bpa}


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    The bucket is versioned, so deleting keys alone leaves noncurrent versions behind and
    delete_bucket fails BucketNotEmpty — which ctx.on_cleanup swallows, so the bucket would leak
    silently. NoSuchBucket means a check already deleted it.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
