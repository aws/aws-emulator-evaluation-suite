"""sseinv-prod-bucket-estate-round-trips-versioning-bpa-tls-policy-and-kms-default."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sseinv-prod-bucket-estate-round-trips-versioning-bpa-tls-policy-and-kms-default"
GROUP = "environment-fidelity"
SERVICES = ["kms", "s3"]

#: What the stack's BucketDeployment seeds into the KMS bucket.
_SEED_KEY = "sample.csv"
_SEED_BODY = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"


@tags("axis:happy-path", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """One bucket holds all five settings at once: versioned, BPA, TLS-only deny policy, aws:kms
    default with no key id, and a seeded object that is a real version under the AWS-managed key.
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-prod-"))
    arn = f"arn:aws:s3:::{bucket}"
    tls_deny = {
        "Sid": "DenyInsecureTransport",
        "Effect": "Deny",
        "Principal": {"AWS": "*"},
        "Action": "s3:*",
        "Resource": [arn, f"{arn}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    block = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
             "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=block)
    _set_default(s3, bucket, "aws:kms")
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(
        {"Version": "2012-10-17", "Statement": [tls_deny]}))
    put = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SEED_BODY)

    versioning = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert versioning == "Enabled", f"versioning reads back {versioning!r}"
    got_block = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert got_block == block, f"public access block reads back {got_block!r}"
    statements = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    assert len(statements) == 1, f"the policy holds {len(statements)} statements: {statements!r}"
    st = statements[0]
    assert (st["Effect"], st["Action"], st["Condition"]) == (
        "Deny", "s3:*", {"Bool": {"aws:SecureTransport": "false"}}
    ), f"the TLS-only statement reads back {st!r}"
    assert sorted(st["Resource"]) == sorted([arn, f"{arn}/*"]), f"resources: {st['Resource']!r}"
    status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
    assert status["IsPublic"] is False, f"a deny-only policy must not be public: {status!r}"

    rule = _default_rule(s3, bucket)["ApplyServerSideEncryptionByDefault"]
    assert rule == {"SSEAlgorithm": "aws:kms"}, (
        f"applying versioning, the block and the policy must leave the aws:kms default intact, "
        f"got {rule!r}"
    )

    listed = _list_keys(s3, bucket)
    assert listed == [_SEED_KEY], f"the bucket lists {listed!r}"
    version = put.get("VersionId")
    assert version and version != "null", f"a versioned bucket must mint a version id: {put!r}"
    head = s3.head_object(Bucket=bucket, Key=_SEED_KEY)
    assert head.get("VersionId") == version, f"head names version {head.get('VersionId')!r}"
    assert head.get("ServerSideEncryption") == "aws:kms", f"the seed reports {head!r}"
    manager = kms.describe_key(KeyId=head["SSEKMSKeyId"])["KeyMetadata"]["KeyManager"]
    assert manager == "AWS", f"the seed is encrypted under a {manager!r}-managed key"
    body = s3.get_object(Bucket=bucket, Key=_SEED_KEY, VersionId=version)["Body"].read()
    assert body == _SEED_BODY, f"the seeded version read back {body!r}"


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
    """Delete every object version and delete marker, then the bucket."""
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
            raise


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
