"""s3-bucket-hardening-config-round-trips-with-service-defaults."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-bucket-hardening-config-round-trips-with-service-defaults"
GROUP = "bucket-hardening"
SERVICES = ["s3"]

_TAGS = {
    "Environment": "Testing",
    "Purpose": "AIOperations",
    "Owner": "AITeam",
    "Project": "AITesting",
}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket's public access block, AES256 default encryption, versioning and tags all read back as
    set, and the keys never sent stay absent: no KMS key id under the AES256 rule and no MFADelete on
    the versioning configuration."""
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-scn-hardened-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAGS.items()]},
    )

    # --- 1. all four public-access booleans survive as booleans, not as truthy strings.
    pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert pab == {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }, f"the public-access block did not round-trip: {pab!r}"

    # --- 2. encryption: the nested structure is intact and the KMS key id stays ABSENT for AES256.
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"expected exactly 1 encryption rule, got {rules!r}"
    default = rules[0].get("ApplyServerSideEncryptionByDefault")
    assert isinstance(default, dict), (
        f"ApplyServerSideEncryptionByDefault must stay a nested map, got {default!r}"
    )
    assert default.get("SSEAlgorithm") == "AES256", (
        f"SSEAlgorithm is {default.get('SSEAlgorithm')!r}, expected 'AES256'"
    )
    assert "KMSMasterKeyID" not in default, (
        f"an AES256 rule declares no KMS key, but the default came back carrying "
        f"KMSMasterKeyID={default.get('KMSMasterKeyID')!r} -- that changes which key data is "
        f"encrypted under"
    )

    # --- 3. versioning: Status survives, and MFADelete stays absent (it was never requested).
    ver = _poll_until(
        lambda: s3.get_bucket_versioning(Bucket=bucket),
        lambda v: v.get("Status") == "Enabled",
        timeout_s=30.0,
        interval_s=2.0,
        description=f"{bucket} reports versioning Enabled",
    )
    assert ver.get("Status") == "Enabled", f"versioning status is {ver.get('Status')!r}"
    assert "MFADelete" not in ver, (
        f"MFADelete was never configured but GetBucketVersioning returned "
        f"{ver.get('MFADelete')!r}"
    )

    # --- 4. tagging: exactly the four tags, no more.
    tag_set = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}
    assert tag_set == _TAGS, f"bucket tags are {tag_set!r}, expected exactly {_TAGS!r}"

    # --- 5. versioning is ENFORCED, not merely declared: two puts of the same key keep two
    #        versions. This is the one claim above that a config echo cannot fake.
    for body in (b"v1", b"v2"):
        s3.put_object(Bucket=bucket, Key="deals.csv", Body=body)
    versions = _poll_until(
        lambda: _version_ids(s3, bucket, "deals.csv"),
        lambda vs: len(vs) == 2,
        timeout_s=60.0,
        interval_s=2.0,
        description=f"{bucket} retains 2 versions of deals.csv",
    )
    assert len(versions) == 2, (
        f"versioning is Enabled so two puts must retain two versions, found {versions!r}"
    )
    assert "null" not in versions, (
        f"an unversioned put yields the 'null' version id; got {versions!r}, which means the "
        f"Enabled status is cosmetic"
    )


def _version_ids(s3, bucket: str, key: str) -> list[str]:
    """Every version id for one key, paginated."""
    out: list[str] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        out.extend(v["VersionId"] for v in page.get("Versions") or [] if v["Key"] == key)
    return out


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
