
"""s3-pab-block-public-acls-rejects-a-public-read-bucket-acl."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-block-public-acls-rejects-a-public-read-bucket-acl"
GROUP = "public-access-block-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With BlockPublicAcls set, PutBucketAcl public-read is AccessDenied and the grant never lands;
    clearing exactly BlockPublicAcls (BlockPublicPolicy and RestrictPublicBuckets stay set) is what
    makes the identical call, and the stored grant, land.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-bktacl-", ObjectOwnership="ObjectWriter")

    code, message = _error(lambda: s3.put_bucket_acl(Bucket=bucket, ACL="public-read"))
    assert code == "AccessDenied", (
        f"PutBucketAcl public-read under the full block must be AccessDenied; got {code!r}"
    )
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    expected_message = (
        f'User: {caller_arn} is not authorized to perform: s3:PutBucketAcl on resource: '
        f'"arn:aws:s3:::{bucket}" because public ACLs are prevented by the BlockPublicAcls '
        f'setting in S3 Block Public Access.'
    )
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    # Relax the block so nothing would MASK a stored grant: BlockPublicAcls and IgnorePublicAcls off.
    _put_pab(s3, bucket, BlockPublicAcls=False, IgnorePublicAcls=False, BlockPublicPolicy=True,
             RestrictPublicBuckets=True)
    leaked = _all_users_permissions(s3.get_bucket_acl(Bucket=bucket))
    assert leaked == [], (
        f"the refused put must not have stored anything: with nothing masking it the bucket ACL must "
        f"still grant AllUsers nothing; got {leaked!r}"
    )

    # Positive control, and the differential barrier for the absence above: the same put is now
    # accepted and the same read reports the grant it stored.
    _poll(lambda: _outcome(lambda: s3.put_bucket_acl(Bucket=bucket, ACL="public-read")),
          lambda o: o == "OK", timeout_s=120.0,
          description="PutBucketAcl public-read is accepted once BlockPublicAcls is cleared")
    granted = _all_users_permissions(s3.get_bucket_acl(Bucket=bucket))
    assert granted == ["READ"], (
        f"the accepted public-read ACL must read back as AllUsers READ; got {granted!r}"
    )


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise



_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab(s3, bucket: str) -> dict:
    """The bucket's PublicAccessBlockConfiguration document, exactly as returned."""
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def _put_pab(s3, bucket: str, **flags) -> None:
    """Write a PublicAccessBlockConfiguration carrying exactly the members passed."""
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(flags))



_ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


def _all_users_permissions(acl: dict) -> list[str]:
    """The permissions an ACL document grants to the AllUsers group, sorted."""
    return sorted(g["Permission"] for g in acl.get("Grants") or []
                  if (g.get("Grantee") or {}).get("URI") == _ALL_USERS)



def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises when the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")



def _outcome(fn) -> str:
    """"OK" when fn() succeeds, else the AWS error code it raised — for polling an access decision."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"



def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Bounded poll: return the first probe() result satisfying predicate, else fail loudly."""
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
