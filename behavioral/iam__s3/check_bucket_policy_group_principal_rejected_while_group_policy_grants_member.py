"""bucket-policy-group-principal-rejected-while-group-policy-grants-member."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "bucket-policy-group-principal-rejected-while-group-policy-grants-member"
GROUP = "policy-validation"
SERVICES = ["iam", "s3"]

_KEY = "test-data.json"
_BODY = b'{"message": "Profile access test file", "testData": {"id": 1, "status": "active"}}'


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An IAM group is not a principal: a bucket policy naming a group ARN is refused MalformedPolicy, unlike its member's ARN.

    Access for the group's members has to come from the group's own policy, which does authorize the member's GetObject.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _make_bucket(ctx, s3, "sim2real-bap-")
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, ContentType="application/json")
    stg, stg_arn = _mint_user(ctx, iam, "sim2real-bap-stg-")

    group = ctx.unique_name("sim2real-bap-readers-")
    group_arn = iam.create_group(GroupName=group)["Group"]["Arn"]
    ctx.on_cleanup(lambda: _drop_group(iam, group))
    iam.put_group_policy(GroupName=group, PolicyName="read-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}]}))
    iam.add_user_to_group(GroupName=group, UserName=stg)

    def grant(principal: str) -> dict:
        return {"Version": "2012-10-17", "Statement": [{
            "Sid": "ReadersRead", "Effect": "Allow", "Principal": {"AWS": principal},
            "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}

    # Positive control: the identical statement naming the member user is accepted.
    _put_bucket_policy(s3, bucket, grant(stg_arn))
    before = s3.get_bucket_policy(Bucket=bucket)["Policy"]

    got = _error(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(grant(group_arn))))
    assert got == ("MalformedPolicy", "Invalid principal in policy"), (
        f"a group ARN as a bucket-policy principal must be refused ('MalformedPolicy', 'Invalid "
        f"principal in policy'); got {got!r}"
    )
    after = s3.get_bucket_policy(Bucket=bucket)["Policy"]
    assert after == before, "the refused write changed the stored bucket policy"

    # With no bucket policy at all, the group's identity policy alone authorizes its member.
    s3.delete_bucket_policy(Bucket=bucket)
    gone = _error(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert gone == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
        f"the bucket policy must be gone before the member reads; got {gone!r}"
    )
    as_stg = _signing_as(ctx, "s3", _mint_key(ctx, iam, stg))
    read = _poll(lambda: _signed(lambda: as_stg.get_object(Bucket=bucket, Key=_KEY)["Body"].read()),
                 lambda r: r[0] == "OK", timeout_s=240, interval_s=5,
                 description="the group's inline policy authorizes the member's GetObject")
    assert read == ("OK", _BODY), f"the member must read the object's exact bytes; got {read!r}"


def _drop_group(iam, group: str) -> None:
    """Remove members and inline policies, then the group; raise unless already gone."""
    try:
        for u in iam.get_group(GroupName=group)["Users"]:
            iam.remove_user_from_group(GroupName=group, UserName=u["UserName"])
        for p in iam.list_group_policies(GroupName=group)["PolicyNames"]:
            iam.delete_group_policy(GroupName=group, PolicyName=p)
        iam.delete_group(GroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


_TAGS = [{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real", "Value": CHECK}]


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"real AWS refuses this call, but it succeeded and returned {result!r}")


def _poll(probe, predicate, *, timeout_s, interval_s, description):
    """Bounded poll on an observable condition; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")


def _make_bucket(ctx, s3, prefix: str, *, versioned: bool = False) -> str:
    """A tagged bucket with every Block Public Access flag on; its teardown is registered at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _mint_user(ctx, iam, prefix: str) -> tuple[str, str]:
    """Create one tagged IAM user with no policy and register its teardown. Returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_user(UserName=name, Tags=_TAGS)["User"]["Arn"]
    ctx.on_cleanup(lambda: _drop_user(iam, name))
    return name, arn


def _drop_user(iam, name: str) -> None:
    """Remove what makes DeleteUser raise DeleteConflict, then the user; raise unless already gone."""
    try:
        for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=name, AccessKeyId=k["AccessKeyId"])
        for p in iam.list_user_policies(UserName=name)["PolicyNames"]:
            iam.delete_user_policy(UserName=name, PolicyName=p)
        for g in iam.list_groups_for_user(UserName=name)["Groups"]:
            iam.remove_user_from_group(GroupName=g["GroupName"], UserName=name)
        iam.delete_user(UserName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _put_bucket_policy(s3, bucket: str, document: dict, *, timeout_s=120, interval_s=4) -> None:
    """Attach a policy, retrying only MalformedPolicy while freshly created principals propagate."""
    deadline = time.monotonic() + timeout_s
    body = json.dumps(document)
    while True:
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=body)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicy" or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _mint_key(ctx, iam, user: str) -> dict:
    """An access key for ``user``; deleted on cleanup before the user (LIFO)."""
    key = iam.create_access_key(UserName=user)["AccessKey"]

    def drop() -> None:
        try:
            iam.delete_access_key(UserName=user, AccessKeyId=key["AccessKeyId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)
    return key


def _signing_as(ctx, service: str, key: dict):
    """A client signing as the key's owner, on this target's endpoint and region."""
    return ctx.client(service, creds={"aws_access_key_id": key["AccessKeyId"],
                                      "aws_secret_access_key": key["SecretAccessKey"]})


def _signed(fn, *, timeout_s=240, interval_s=3):
    """("OK", result) or (code, message) for a call signed with a fresh key.

    Only InvalidAccessKeyId, which S3 answers until the new key replicates, is retried.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return "OK", fn()
        except ClientError as exc:
            err = exc.response["Error"]
        if err["Code"] != "InvalidAccessKeyId":
            return err["Code"], err.get("Message")
        if time.monotonic() >= deadline:
            raise AssertionError(f"the minted access key was still unknown to S3 after {timeout_s}s")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
