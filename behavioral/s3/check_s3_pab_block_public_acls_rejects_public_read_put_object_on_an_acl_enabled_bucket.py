
"""s3-pab-block-public-acls-rejects-public-read-put-object-on-an-acl-enabled-bucket."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-block-public-acls-rejects-public-read-put-object-on-an-acl-enabled-bucket"
GROUP = "public-access-block-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BlockPublicAcls alone refuses a public-read PutObject on an ACL-enabled bucket with
    AccessDenied, while a private canned ACL in the same shape is accepted; lifting the block
    makes the identical public-read call succeed.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-objacl-", ObjectOwnership="ObjectWriter")
    key = "public.txt"

    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller_arn.split(":")[1]
    expected = (
        f"User: {caller_arn} is not authorized to perform: s3:PutObject on resource: "
        f'"arn:{partition}:s3:::{bucket}/{key}" because public ACLs are prevented by the '
        "BlockPublicAcls setting in S3 Block Public Access."
    )
    code, message = _error(lambda: s3.put_object(Bucket=bucket, Key=key, Body=b"p",
                                                  ACL="public-read"))
    assert (code, message) == ("AccessDenied", expected), (
        f"a public-read PutObject under BlockPublicAcls on an ACL-enabled bucket must be "
        f"AccessDenied with the exact BlockPublicAcls message; got {(code, message)!r}"
    )
    head = _error_code(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert head == "404", f"the refused PutObject must have stored nothing; HeadObject gave {head!r}"

    s3.put_object(Bucket=bucket, Key="private.txt", Body=b"q", ACL="private")
    got = s3.get_object(Bucket=bucket, Key="private.txt")["Body"].read()
    assert got == b"q", f"a private-ACL PutObject must be accepted and read back; got {got!r}"

    # Lift BlockPublicAcls alone; the other three guards stay on so nothing turns public besides
    # the one grant under test, and the identical call that was just refused now succeeds.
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
        lambda: s3.put_object(Bucket=bucket, Key=key, Body=b"p", ACL="public-read")
    )
    assert restored["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"with BlockPublicAcls lifted the identical public-read PutObject must succeed; got "
        f"{restored!r}"
    )
    # IgnorePublicAcls stays on, so whether the stored ACL shows an AllUsers grant rests on that
    # separate, still-enabled setting rather than on BlockPublicAcls: not asserted here.


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    return name


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if resp.get("Errors"):
                raise AssertionError(
                    f"could not delete {len(resp['Errors'])} version(s) in {bucket}: "
                    f"{resp['Errors'][:3]!r}"
                )
    s3.delete_bucket(Bucket=bucket)


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises when the call unexpectedly SUCCEEDS."""
    return _error(fn)[0]


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the AWS error fn() raises; raises when the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
