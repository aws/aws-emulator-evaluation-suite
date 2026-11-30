"""s3-public-read-object-acl-rejected-when-block-public-acls-enabled."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-public-read-object-acl-rejected-when-block-public-acls-enabled"
GROUP = "bucket-hardening"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BlockPublicAcls rejects a public-read PutObjectAcl with AccessDenied and grants nothing, while
    a non-public canned ACL succeeds; with the block lifted the same call succeeds, and
    IgnorePublicAcls still denies an anonymous GET."""
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-scn-aclblock-")
    # Under the BucketOwnerEnforced default every PutObjectAcl fails with
    # AccessControlListNotSupported, which would pass the negative for the wrong reason.
    kwargs = {"Bucket": bucket, "ObjectOwnership": "ObjectWriter"}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))

    # Full setup: ACLs are enabled on this bucket, and only the public ones are blocked.
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_object(Bucket=bucket, Key="deals.csv", Body=b"deal_id\nD1\n")
    baseline = s3.get_object_acl(Bucket=bucket, Key="deals.csv")
    assert baseline["Owner"]["ID"], (
        f"the ACL machinery must be live on this bucket for the negative below to mean anything; "
        f"GetObjectAcl returned {baseline!r}"
    )

    # --- break exactly one thing: ask for a PUBLIC canned ACL.
    code, message = _error(
        lambda: s3.put_object_acl(Bucket=bucket, Key="deals.csv", ACL="public-read")
    )
    assert code == "AccessDenied", (
        f"BlockPublicAcls=True must reject a public-read object ACL with AccessDenied, got {code!r}"
    )
    # The message names the caller's own identity, read here rather than pinned.
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    expected = (
        f'User: {caller_arn} is not authorized to perform: s3:PutObjectAcl on resource: '
        f'"arn:aws:s3:::{bucket}/deals.csv" because public ACLs are prevented by the '
        f'BlockPublicAcls setting in S3 Block Public Access.'
    )
    assert message == expected, f"expected the message {expected!r}, got {message!r}"

    # --- the effect is absent: no AllUsers grant reached the object.
    after = s3.get_object_acl(Bucket=bucket, Key="deals.csv")
    grantees = [(g.get("Grantee") or {}).get("URI") for g in after.get("Grants") or []]
    assert "http://acs.amazonaws.com/groups/global/AllUsers" not in grantees, (
        f"the rejected call still granted public access: grants are {after.get('Grants')!r}"
    )
    assert grantees == [None] * len(grantees), (
        f"no group grantee should exist on the object at all, got URIs {grantees!r}"
    )

    # --- the positive control: the SAME API with a non-public canned ACL succeeds.
    s3.put_object_acl(Bucket=bucket, Key="deals.csv", ACL="bucket-owner-full-control")
    control = s3.get_object_acl(Bucket=bucket, Key="deals.csv")
    perms = sorted(g["Permission"] for g in control.get("Grants") or [])
    assert perms == ["FULL_CONTROL"], (
        f"the control ACL should leave the bucket owner with exactly FULL_CONTROL, got "
        f"{control.get('Grants')!r} -- so PutObjectAcl itself works and only the PUBLIC form was "
        f"blocked"
    )

    # --- restore: lift BlockPublicAcls alone and repeat the IDENTICAL call. IgnorePublicAcls and
    # RestrictPublicBuckets stay on, so whatever the call stores is never honoured: nothing turns public.
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    restored = _when_block_lifted(
        lambda: s3.put_object_acl(Bucket=bucket, Key="deals.csv", ACL="public-read")
    )
    assert restored["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"with BlockPublicAcls lifted the identical public-read call must succeed, got {restored!r}"
    )
    # IgnorePublicAcls keeps an anonymous read refused. The absence of an AllUsers grant is not
    # asserted here, since it may rest on account-level settings rather than the bucket's.
    anonymous = ctx.client("s3", config=_unsigned())
    code, message = _error(lambda: anonymous.get_object(Bucket=bucket, Key="deals.csv"))
    assert code == "AccessDenied", (
        f"IgnorePublicAcls=True must keep an anonymous GET refused after the public-read call was "
        f"accepted, got {code!r}"
    )
    assert message == "Access Denied", (
        f"the anonymous refusal must carry the exact message 'Access Denied'; got {message!r}"
    )


def _unsigned():
    from botocore import UNSIGNED
    from botocore.config import Config

    return Config(signature_version=UNSIGNED)


def _when_block_lifted(call, *, timeout_s: float = 60.0):
    """call(), retrying only the AccessDenied a just-lifted BlockPublicAcls can still answer."""
    import time

    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(3)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
