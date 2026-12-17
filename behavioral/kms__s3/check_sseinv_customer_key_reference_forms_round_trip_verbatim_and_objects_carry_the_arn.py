"""sseinv-customer-key-reference-forms-round-trip-verbatim-and-objects-carry-the-arn."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sseinv-customer-key-reference-forms-round-trip-verbatim-and-objects-carry-the-arn"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]


@tags("axis:happy-path", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A customer key given as id, ARN or alias is stored verbatim; objects carry its ARN.

    S3 does not canonicalise a default-encryption key reference to an ARN, yet every object
    written under any of the three spellings resolves through KMS to the same key ARN.
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    key = _new_key(ctx, "sim2real sseinv reference forms")
    alias = "alias/" + ctx.unique_name("sim2real-sseinv-")
    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(lambda: kms.delete_alias(AliasName=alias))
    assert key["KeyManager"] == "CUSTOMER", f"a created key must be customer-managed: {key!r}"

    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-forms-"))
    forms = {"id": key["KeyId"], "arn": key["Arn"], "alias": alias}
    for form, reference in forms.items():
        _set_default(s3, bucket, "aws:kms", reference)
        stored = _default_rule(s3, bucket)["ApplyServerSideEncryptionByDefault"]
        assert stored == {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": reference}, (
            f"the {form} form must be stored verbatim as {reference!r}, got {stored!r}"
        )
        s3.put_object(Bucket=bucket, Key=f"by-{form}.txt", Body=form.encode())
        head = s3.head_object(Bucket=bucket, Key=f"by-{form}.txt")
        assert head.get("ServerSideEncryption") == "aws:kms", f"{form}: {head!r}"
        assert head.get("SSEKMSKeyId") == key["Arn"], (
            f"an object written under the {form} form must name the key ARN {key['Arn']!r}, "
            f"got {head.get('SSEKMSKeyId')!r}"
        )

    listed = _list_keys(s3, bucket)
    assert listed == ["by-alias.txt", "by-arn.txt", "by-id.txt"], f"the bucket lists {listed!r}"
    for form in forms:
        body = s3.get_object(Bucket=bucket, Key=f"by-{form}.txt")["Body"].read()
        assert body == form.encode(), f"by-{form}.txt read back {body!r}"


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
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_key(ctx, description: str) -> dict:
    """A symmetric customer-managed key, tagged for cleanup; its teardown registered at once."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=description,
                           Tags=[{"TagKey": "sim2real", "TagValue": "sseinv"}])["KeyMetadata"]

    def _drop(key_id=meta["KeyId"]) -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "KMSInvalidStateException":
                try:
                    _key_state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                except Exception:
                    raise exc
                if _key_state not in ("PendingDeletion", "PendingReplicaDeletion"):
                    raise
            if exc.response["Error"]["Code"] != "KMSInvalidStateException":
                raise

    ctx.on_cleanup(_drop)
    return meta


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
