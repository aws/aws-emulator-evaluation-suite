"""object-acl-put-on-removed-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-acl-put-on-removed-version-rejected"
GROUP = "object-acl-versions"
SERVICES = ["s3"]

_KEY = "ledger/entry.csv"
_GONE = ("NoSuchVersion", "The specified version does not exist.")


def _refusal(call):
    """(Code, Message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _grant_pairs(acl: dict) -> set:
    return {(g["Grantee"].get("ID"), g["Permission"]) for g in acl["Grants"]}


def _purge_and_remove(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if left:
                    raise AssertionError(f"DeleteObjects kept {len(left)} version(s): {left[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutObjectAcl naming a version id that was permanently deleted is refused with NoSuchVersion,
    changes no surviving version's ACL, and the same grant on a live version id is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectAcl.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-acl-gone-")
    create = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _purge_and_remove(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    kept = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"row,1")["VersionId"]
    removed = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"row,2")["VersionId"]
    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=removed)

    listed = {
        v["VersionId"]
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=_KEY)
        for v in page.get("Versions", [])
    }
    assert listed == {kept}, f"after deleting one of two versions the key lists {len(listed)} version(s)"

    owner = s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=kept)["Owner"]["ID"]
    grants = {"GrantFullControl": f'id="{owner}"', "GrantReadACP": f'id="{owner}"'}

    got = _refusal(lambda: s3.put_object_acl(Bucket=bucket, Key=_KEY, VersionId=removed, **grants))
    assert got == _GONE, f"PutObjectAcl on a deleted version id answered {got!r}, expected {_GONE!r}"

    read = _refusal(lambda: s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=removed))
    assert read == _GONE, f"GetObjectAcl on the deleted version id answered {read!r}, expected {_GONE!r}"
    survivor = _grant_pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=kept))
    assert survivor == {(owner, "FULL_CONTROL")}, (
        f"the refused PutObjectAcl left the surviving version with grants {survivor!r}"
    )

    s3.put_object_acl(Bucket=bucket, Key=_KEY, VersionId=kept, **grants)
    applied = _grant_pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=kept))
    want = {(owner, "FULL_CONTROL"), (owner, "READ_ACP")}
    assert applied == want, f"the same grant on the live version id stored {applied!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
