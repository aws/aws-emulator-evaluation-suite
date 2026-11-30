"""object-acl-put-on-delete-marker-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-acl-put-on-delete-marker-version-rejected"
GROUP = "object-acl-versions"
SERVICES = ["s3"]

_KEY = "archive/photo.bin"
_MARKER_CODE = "MethodNotAllowed"
_MARKER_MESSAGE = "The specified method is not allowed against this resource."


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
    """A delete marker carries no ACL: PutObjectAcl naming its version id is refused, the marker
    stays the current version, and the same grant on the object's real version is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-acl-marker-")
    create = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _purge_and_remove(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    data_version = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"\x00\x01\x02")["VersionId"]
    deleted = s3.delete_object(Bucket=bucket, Key=_KEY)
    assert deleted.get("DeleteMarker") is True, f"a versionless delete returned {deleted!r}"
    marker = deleted["VersionId"]

    owner = s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=data_version)["Owner"]["ID"]
    grants = {"GrantFullControl": f'id="{owner}"', "GrantReadACP": f'id="{owner}"'}

    got = _refusal(lambda: s3.put_object_acl(Bucket=bucket, Key=_KEY, VersionId=marker, **grants))
    code, message = got
    assert code == _MARKER_CODE, f"PutObjectAcl on a delete marker answered code {code!r}, expected {_MARKER_CODE!r}"
    assert message == _MARKER_MESSAGE, f"PutObjectAcl on a delete marker said {message!r}, expected {_MARKER_MESSAGE!r}"

    markers = [
        m
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=_KEY)
        for m in page.get("DeleteMarkers", [])
    ]
    assert [(m["VersionId"], m["IsLatest"]) for m in markers] == [(marker, True)], (
        f"after the refused PutObjectAcl the key holds {len(markers)} marker(s): "
        f"{[m['IsLatest'] for m in markers]!r} latest flags, expected the one marker still current"
    )

    s3.put_object_acl(Bucket=bucket, Key=_KEY, VersionId=data_version, **grants)
    applied = _grant_pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=data_version))
    want = {(owner, "FULL_CONTROL"), (owner, "READ_ACP")}
    assert applied == want, f"the grant on the data version stored {applied!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
