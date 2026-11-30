"""get-object-archived-version-rejected-while-sibling-version-reads."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-archived-version-rejected-while-sibling-version-reads"
GROUP = "storage-class"
SERVICES = ["s3"]

_MESSAGE = "The operation is not valid for the object's storage class"


def _versioned_bucket(ctx, s3) -> str:
    """A fresh versioned bucket in ctx.region whose teardown deletes every version first."""
    name = ctx.unique_name("sim2real-arcver-")
    kwargs = {"Bucket": name}
    # CreateBucket refuses a LocationConstraint naming us-east-1, so it is passed only elsewhere.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version and the bucket; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the read was expected to be refused but succeeded: {result!r}")


def _version_classes(s3, bucket: str, key: str) -> dict:
    """VersionId -> StorageClass for every version of ``key``."""
    found = {}
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        for v in page.get("Versions") or []:
            if v["Key"] == key:
                found[v["VersionId"]] = v.get("StorageClass")
    return found


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Archival is per version: GetObject refuses a GLACIER version with InvalidObjectState whether
    it is current or reached by VersionId, while a STANDARD version of the same key still reads.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html
    """
    s3 = ctx.client("s3")
    bucket = _versioned_bucket(ctx, s3)
    key = "ledger/2024.bin"
    cold_body, warm_body = b"archived generation", b"live generation"

    cold = s3.put_object(Bucket=bucket, Key=key, Body=cold_body, StorageClass="GLACIER")["VersionId"]
    warm = s3.put_object(Bucket=bucket, Key=key, Body=warm_body)["VersionId"]
    assert cold != warm, "two writes to a versioned key returned the same VersionId"

    # The current version is STANDARD and reads; the archived one beneath it does not.
    current = s3.get_object(Bucket=bucket, Key=key)
    assert current["VersionId"] == warm, "GetObject without VersionId did not serve the newest write"
    assert current["Body"].read() == warm_body, "the STANDARD current version did not read back"
    got = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key, VersionId=cold))
    assert got == ("InvalidObjectState", _MESSAGE), (
        f"GetObject of the GLACIER noncurrent version gave {got!r}, "
        f"expected ('InvalidObjectState', {_MESSAGE!r})"
    )
    head = s3.head_object(Bucket=bucket, Key=key, VersionId=cold)
    assert head.get("StorageClass") == "GLACIER", (
        f"HeadObject of the archived version reported StorageClass {head.get('StorageClass')!r}"
    )
    assert head.get("ContentLength") == len(cold_body), (
        f"HeadObject of the archived version reported ContentLength {head.get('ContentLength')!r}"
    )

    # An archived write on top makes the current read refuse, while the STANDARD one stays readable.
    newest = s3.put_object(Bucket=bucket, Key=key, Body=b"archived again", StorageClass="GLACIER")
    top = newest["VersionId"]
    got = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert got == ("InvalidObjectState", _MESSAGE), (
        f"GetObject of a key whose current version is GLACIER gave {got!r}, "
        f"expected ('InvalidObjectState', {_MESSAGE!r})"
    )
    old_warm = s3.get_object(Bucket=bucket, Key=key, VersionId=warm)
    assert old_warm["Body"].read() == warm_body, "the STANDARD version stopped reading by VersionId"

    classes = _version_classes(s3, bucket, key)
    expected = {cold: "GLACIER", warm: "STANDARD", top: "GLACIER"}
    assert classes == expected, (
        f"ListObjectVersions reported {len(classes)} version(s) with classes "
        f"{sorted(classes.values())!r}, expected GLACIER, STANDARD, GLACIER per version"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
