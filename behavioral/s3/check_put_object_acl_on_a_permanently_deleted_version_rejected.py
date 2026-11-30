"""put-object-acl-on-a-permanently-deleted-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-acl-on-a-permanently-deleted-version-rejected"
GROUP = "version-acl"
SERVICES = ["s3"]

_KEY = "reports/summary.csv"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _permissions(s3, bucket: str, version_id: str) -> list[str]:
    acl = s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=version_id)
    return sorted(g["Permission"] for g in acl["Grants"])


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """PutObjectAcl naming a version that was permanently deleted is refused as a missing version,
    while the same grant on the surviving version of the key is applied.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectAcl.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-goneacl")[:63].lower()
    params = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    kept = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"region,total\nwest,7\n")["VersionId"]
    gone = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"region,total\nwest,9\n")["VersionId"]
    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=gone)

    listed = [
        v["VersionId"]
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=_KEY)
        for v in page.get("Versions", [])
    ]
    assert listed == [kept], f"after the versioned delete the key lists {len(listed)} version(s)"

    owner = s3.get_bucket_acl(Bucket=bucket)["Owner"]["ID"]
    grant = {"GrantFullControl": f'id="{owner}"', "GrantReadACP": f'id="{owner}"'}

    got = _refusal(
        lambda: s3.put_object_acl(Bucket=bucket, Key=_KEY, VersionId=gone, **grant)
    )
    assert got == ("NoSuchVersion", "The specified version does not exist."), (
        f"PutObjectAcl on a permanently deleted version answered {got!r}"
    )
    assert _permissions(s3, bucket, kept) == ["FULL_CONTROL"], (
        f"the refused call changed the surviving version's grants to {_permissions(s3, bucket, kept)!r}"
    )

    s3.put_object_acl(Bucket=bucket, Key=_KEY, VersionId=kept, **grant)
    assert _permissions(s3, bucket, kept) == ["FULL_CONTROL", "READ_ACP"], (
        f"the same grant on the surviving version left {_permissions(s3, bucket, kept)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
