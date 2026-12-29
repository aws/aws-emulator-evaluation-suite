"""put-object-overwrite-replaces-the-object-acl."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-overwrite-replaces-the-object-acl"
GROUP = "object-acl"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Overwriting an object with PutObject replaces its ACL with the one the new write carries:
    an explicit grant is dropped by a plain overwrite, and a later grant does not merge the old one.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    owner = s3.get_bucket_acl(Bucket=bucket)["Owner"]["ID"]
    assert len(owner) == 64, f"the bucket owner's canonical id has {len(owner)} characters, expected 64"
    key = "acl/overwritten.txt"
    read_only = {(owner, "READ")}
    owner_full = {(owner, "FULL_CONTROL")}

    s3.put_object(Bucket=bucket, Key=key, Body=b"first write", GrantRead=f'id="{owner}"')
    granted = _grants(s3, bucket, key)
    assert granted == read_only, f"the first write's ACL is {sorted(granted)!r}, expected READ only"

    s3.put_object(Bucket=bucket, Key=key, Body=b"second write")
    plain = _grants(s3, bucket, key)
    assert plain == owner_full, (
        f"after a plain overwrite the ACL is {sorted(plain)!r}, expected the default owner grant only"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == b"second write", f"the overwritten object reads {body!r}"

    s3.put_object(Bucket=bucket, Key=key, Body=b"third write", GrantRead=f'id="{owner}"')
    regranted = _grants(s3, bucket, key)
    assert regranted == read_only, (
        f"after a granting overwrite the ACL is {sorted(regranted)!r}; the earlier FULL_CONTROL must not remain"
    )

    # A neighbour key never overwritten keeps the default grant throughout.
    s3.put_object(Bucket=bucket, Key="acl/untouched.txt", Body=b"x")
    untouched = _grants(s3, bucket, "acl/untouched.txt")
    assert untouched == owner_full, f"an object written once without ACL headers has {sorted(untouched)!r}"


def _grants(s3, bucket: str, key: str) -> set:
    acl = s3.get_object_acl(Bucket=bucket, Key=key)
    return {(g["Grantee"].get("ID"), g["Permission"]) for g in acl["Grants"]}


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for o in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=o["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-behav-oacl-").lower()
    args = {"Bucket": name, "ObjectOwnership": "ObjectWriter"}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
