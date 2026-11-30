"""get-object-version-id-denied-without-s3-get-object-version."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "get-object-version-id-denied-without-s3-get-object-version"
GROUP = "auth_enforcement"
SERVICES = ["iam", "s3"]

_SEED_KEY = "test-data.json"
_TAGS = [{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real", "Value": CHECK}]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A user granted only s3:GetObject on a versioned bucket reads the current object by key, but
    is refused exactly AccessDenied for a read naming a VersionId -- the prior version's, or even
    the current version's -- because naming a version is the separate action s3:GetObjectVersion.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    est = _build_estate(ctx, s3, iam)
    bucket = est["bucket"]
    old_vid = est["version"]
    new_body = _seed_body() + b"\n"
    new_vid = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=new_body,
                            ContentType="application/json")["VersionId"]
    assert old_vid and new_vid and old_vid != new_vid, (
        f"a versioned bucket must mint a distinct version id per write; got {old_vid!r} and {new_vid!r}"
    )
    as_dev = _signing_as(ctx, "s3", _mint_key(ctx, iam, est["dev"]))

    cur = _poll(lambda: _read(as_dev, bucket, _SEED_KEY), lambda b: b == new_body,
                timeout_s=240, interval_s=4, description="the named user reads the current version")
    assert cur == new_body, f"positive control: the current-version read returned {cur!r}"

    want = ("AccessDenied",
            f"User: {est['dev_arn']} is not authorized to perform: s3:GetObjectVersion on resource: "
            f"\"arn:aws:s3:::{bucket}/{_SEED_KEY}\" because no identity-based policy allows the "
            f"s3:GetObjectVersion action")
    old = _read(as_dev, bucket, _SEED_KEY, VersionId=old_vid)
    assert old == want, (
        f"naming the prior version's id requires s3:GetObjectVersion, which the policy does not "
        f"grant; expected {want!r}, got {old!r}"
    )
    named_cur = _read(as_dev, bucket, _SEED_KEY, VersionId=new_vid)
    assert named_cur == want, (
        f"the action follows the request's form: naming even the CURRENT version's id is still "
        f"s3:GetObjectVersion; expected {want!r}, got {named_cur!r}"
    )
    owner_old = s3.get_object(Bucket=bucket, Key=_SEED_KEY, VersionId=old_vid)["Body"].read()
    assert owner_old == est["body"], (
        f"the owner's read of the prior version must return the original bytes; got {owner_old!r}"
    )


def _seed_body() -> bytes:
    """A small JSON document whose timestamp changes on every call, so each write mints a
    distinct version."""
    return json.dumps({
        "message": "Profile access test file",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "testData": {"id": 1, "status": "active"},
    }).encode()


def _estate_policy(bucket: str, dev_arn: str) -> dict:
    """Deny insecure transport, plus the one grant under test: the named user gets s3:GetObject
    and s3:ListBucket, never s3:GetObjectVersion."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": {"AWS": "*"},
                "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            {
                "Sid": "AllowDevProfileRead",
                "Effect": "Allow",
                "Principal": {"AWS": dev_arn},
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
        ],
    }


def _build_estate(ctx, s3, iam) -> dict:
    """A hardened versioned bucket holding the seeded JSON object, a DEV user the bucket policy
    names, and a STAGING user it does not. Neither user gets an identity policy."""
    bucket = ctx.unique_name("sim2real-bap-")
    _create_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    _harden_bucket(s3, bucket)
    body = _seed_body()
    put = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=body, ContentType="application/json")
    dev, dev_arn = _mint_user(ctx, iam, "sim2real-bap-dev-")
    stg, stg_arn = _mint_user(ctx, iam, "sim2real-bap-stg-")
    policy = _estate_policy(bucket, dev_arn)
    _put_bucket_policy(s3, bucket, policy)
    return {"bucket": bucket, "body": body, "version": put.get("VersionId"), "policy": policy,
            "dev": dev, "dev_arn": dev_arn, "stg": stg, "stg_arn": stg_arn}


def _poll(probe, predicate, *, timeout_s, interval_s, description):
    """Bounded poll. RAISES on timeout -- never returns its last value on failure."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")


def _create_bucket(ctx, s3, bucket: str) -> None:
    """Create the tagged bucket in the runner's region (CreateBucket refuses a us-east-1
    constraint and requires one everywhere else; both arms create the bucket, so nothing is
    guarded by it)."""
    # us-east-1 is named because it is the one region whose CreateBucket REFUSES a
    # LocationConstraint; the check itself runs in whatever region the target gives it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.get_waiter("bucket_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})


def _harden_bucket(s3, bucket: str) -> None:
    """The bucket's posture under test: versioned, SSE-S3, every Block Public Access flag on."""
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker (the bucket is versioned, so a plain
    delete_object only stacks a marker and delete_bucket then fails BucketNotEmpty), then the
    bucket; raise unless it is already gone."""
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
    """Create one tagged IAM user and register its teardown immediately. Returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_user(UserName=name, Tags=_TAGS)["User"]["Arn"]
    ctx.on_cleanup(lambda: _drop_user(iam, name))
    return name, arn


def _drop_user(iam, name: str) -> None:
    """Remove what makes DeleteUser raise DeleteConflict, then the user; raise unless already
    gone."""
    try:
        for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=name, AccessKeyId=k["AccessKeyId"])
        for p in iam.list_user_policies(UserName=name)["PolicyNames"]:
            iam.delete_user_policy(UserName=name, PolicyName=p)
        for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
            iam.detach_user_policy(UserName=name, PolicyArn=p["PolicyArn"])
        for g in iam.list_groups_for_user(UserName=name)["Groups"]:
            iam.remove_user_from_group(GroupName=g["GroupName"], UserName=name)
        iam.delete_user(UserName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _mint_key(ctx, iam, user: str) -> dict:
    """An access key for ``user``, deleted on cleanup (before the user: LIFO); raise unless
    already gone."""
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
    """A client signing as the key's owner. ``ctx.client(..., creds=...)`` keeps this target's
    endpoint, region and TLS settings, so the second identity can never reach another host."""
    return ctx.client(service, creds={"aws_access_key_id": key["AccessKeyId"],
                                      "aws_secret_access_key": key["SecretAccessKey"]})


def _signed(fn, *, timeout_s=240, interval_s=3):
    """Run a call signed with a freshly minted key, retrying ONE specific refusal: S3 answers
    InvalidAccessKeyId until IAM's replica reaches the front end that serves the request -- and,
    measured on real AWS, a key that has already worked once can still draw InvalidAccessKeyId from
    another front end seconds later. Returns ("OK", result) or the (code, message) tuple for any
    other answer, which the caller asserts exactly. A key that never becomes known raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return "OK", fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            code = err.get("Code") or "NO_ERROR_CODE"
        if code != "InvalidAccessKeyId":
            return code, err.get("Message")
        if time.monotonic() >= deadline:
            raise AssertionError(f"the minted access key was still unknown to S3 after {timeout_s}s")
        time.sleep(interval_s)


def _put_bucket_policy(s3, bucket: str, document: dict, *, timeout_s=120, interval_s=4) -> None:
    """Attach the bucket policy, retrying only the just-created-principal race: S3 answers
    MalformedPolicy ("Invalid principal in policy") until a fresh IAM user has propagated."""
    deadline = time.monotonic() + timeout_s
    body = json.dumps(document)
    while True:
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=body)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code != "MalformedPolicy" or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _read(client, bucket: str, key: str, **kw):
    """The object's bytes, or the (code, message) tuple AWS returns for a refusal."""
    code, result = _signed(lambda: client.get_object(Bucket=bucket, Key=key, **kw))
    if code == "OK":
        return result["Body"].read()
    return (code, result)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
