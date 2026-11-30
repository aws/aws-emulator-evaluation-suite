"""sseinv-inventory-partitions-buckets-into-kms-and-s3-managed."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-inventory-partitions-buckets-into-kms-and-s3-managed"
GROUP = "encryption-inventory"
SERVICES = ["kms", "s3"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paginated ListBuckets plus each bucket's default rule partitions four buckets into
    AWS-managed SSE-KMS, customer-key SSE-KMS, and SSE-S3 (an unconfigured bucket included).
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    tok = ctx.unique_name("sim2real-sseinv-inv-")
    key = _new_key(ctx, "sim2real sseinv customer key")

    planned = {
        f"{tok}-awskms": ("aws:kms", None),
        f"{tok}-cmk": ("aws:kms", key["Arn"]),
        f"{tok}-aes": ("AES256", None),
        f"{tok}-default": None,
    }
    for name, rule in planned.items():
        _make_bucket(ctx, name)
        if rule is not None:
            _set_default(s3, name, rule[0], rule[1])

    listed: list[str] = []
    kwargs = {"Prefix": tok, "MaxBuckets": 2}
    while True:
        page = s3.list_buckets(**kwargs)
        listed.extend(b["Name"] for b in page.get("Buckets") or [])
        if not page.get("ContinuationToken"):
            break
        kwargs["ContinuationToken"] = page["ContinuationToken"]
    assert sorted(listed) == sorted(planned), (
        f"ListBuckets under the token enumerated {sorted(listed)!r}, the estate is "
        f"{sorted(planned)!r}"
    )

    kms_aws, kms_customer, sse_s3 = [], [], []
    for name in sorted(listed):
        by_default = _default_rule(s3, name)["ApplyServerSideEncryptionByDefault"]
        algorithm = by_default["SSEAlgorithm"]
        if algorithm == "AES256":
            assert "KMSMasterKeyID" not in by_default, f"{name}: {by_default!r}"
            sse_s3.append(name)
            continue
        assert algorithm == "aws:kms", f"{name} reports an unexpected algorithm {algorithm!r}"
        key_id = by_default.get("KMSMasterKeyID")
        if key_id is None:
            kms_aws.append(name)
            continue
        manager = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyManager"]
        (kms_aws if manager == "AWS" else kms_customer).append(name)

    assert kms_aws == [f"{tok}-awskms"], f"AWS-managed SSE-KMS buckets: {kms_aws!r}"
    assert kms_customer == [f"{tok}-cmk"], f"customer-key SSE-KMS buckets: {kms_customer!r}"
    assert sse_s3 == sorted([f"{tok}-aes", f"{tok}-default"]), (
        f"SSE-S3 buckets: {sse_s3!r} -- a bucket left at the default must land here too"
    )
    cmk_rule = _default_rule(s3, f"{tok}-cmk")["ApplyServerSideEncryptionByDefault"]
    assert cmk_rule.get("KMSMasterKeyID") == key["Arn"], (
        f"the customer-key bucket stores {cmk_rule!r}, it was given {key['Arn']!r}"
    )


def _make_bucket(ctx, name: str, region: str | None = None) -> str:
    """Create a bucket in `region` (default: the target's) and register its teardown at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    kwargs = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket must carry NO LocationConstraint.
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failure raises."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _new_key(ctx, description: str) -> dict:
    """A symmetric customer-managed key; its teardown (7-day scheduled deletion) registered at once."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=description)["KeyMetadata"]

    def _drop(key_id=meta["KeyId"]) -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except Exception as exc:  # noqa: BLE001 - already pending deletion is fine
            if "pending deletion" not in str(exc).lower():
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
