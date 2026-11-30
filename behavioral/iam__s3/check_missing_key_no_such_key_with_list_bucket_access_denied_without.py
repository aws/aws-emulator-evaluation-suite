"""missing-key-no-such-key-with-list-bucket-access-denied-without."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "missing-key-no-such-key-with-list-bucket-access-denied-without"
GROUP = "auth_enforcement"
SERVICES = ["iam", "s3"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetObject of a missing key answers NoSuchKey to a caller granted s3:ListBucket, but
    AccessDenied to a caller granted s3:GetObject alone, since S3 hides object existence from a
    caller who cannot list."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    est = _build_estate(ctx, s3, iam)
    bucket = est["bucket"]
    get_only, get_only_arn = _mint_user(ctx, iam, "sim2real-bap-get-")
    policy = est["policy"]
    policy["Statement"].append({
        "Sid": "AllowGetOnly", "Effect": "Allow", "Principal": {"AWS": get_only_arn},
        "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"})
    _put_bucket_policy(s3, bucket, policy)

    as_dev = _signing_as(ctx, "s3", _mint_key(ctx, iam, est["dev"]))
    as_get = _signing_as(ctx, "s3", _mint_key(ctx, iam, get_only))
    for who, client in (("dev", as_dev), ("get-only", as_get)):
        body = _poll(lambda c=client: _read(c, bucket, _SEED_KEY), lambda b: b == est["body"],
                     timeout_s=240, interval_s=4, description=f"the {who} user reads the seeded key")
        assert body == est["body"], f"positive control: the {who} user's read returned {body!r}"

    missing = "absent/" + ctx.unique_name("nokey-") + ".json"
    with_list = _read(as_dev, bucket, missing)
    assert with_list == "NoSuchKey", (
        f"a caller holding s3:ListBucket learns that the key is absent: expected NoSuchKey, got "
        f"{with_list!r}"
    )
    without_list = _read(as_get, bucket, missing)
    assert without_list == "AccessDenied", (
        f"a caller WITHOUT s3:ListBucket must not learn whether the key exists: expected exactly "
        f"AccessDenied, got {without_list!r}"
    )


_SEED_KEY = "test-data.json"
_TAGS = [{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real", "Value": CHECK}]


def _seed_body() -> bytes:
    """The one object both grants must be able to read: a small JSON document timestamped at
    run time."""
    return json.dumps({
        "message": "Profile access test file",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "testData": {"id": 1, "status": "active"},
    }).encode()


def _estate_policy(bucket: str, dev_arn: str) -> dict:
    """The bucket policy: a deny of insecure transport plus the dev user's GetObject+ListBucket
    grant."""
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
    """One hardened bucket holding the seeded JSON object and a dev user the bucket policy names,
    with no identity policy of its own. Access keys are minted by the checks that sign as a user."""
    bucket = ctx.unique_name("sim2real-bap-")
    _create_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    _harden_bucket(s3, bucket)
    body = _seed_body()
    put = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=body, ContentType="application/json")
    dev, dev_arn = _mint_user(ctx, iam, "sim2real-bap-dev-")
    policy = _estate_policy(bucket, dev_arn)
    _put_bucket_policy(s3, bucket, policy)
    return {"bucket": bucket, "body": body, "version": put.get("VersionId"), "policy": policy,
            "dev": dev, "dev_arn": dev_arn}


def _code(fn) -> str:
    """The AWS error code of a call real AWS MUST refuse; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code") or "NO_ERROR_CODE"
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


def _outcome(fn) -> str:
    """``"OK"`` on success, else the AWS error code. Only ever fed to ``_poll`` (which raises on
    timeout) or compared against one exact expected value."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code") or "NO_ERROR_CODE"
    return "OK"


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
    """Create the bucket in the runner's region (CreateBucket refuses a us-east-1 constraint and
    requires one everywhere else; both arms create the bucket, so nothing is guarded by it)."""
    # us-east-1 is named because it is the one region whose CreateBucket REFUSES a
    # LocationConstraint; the check itself runs in whatever region the target gives it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.get_waiter("bucket_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})


def _harden_bucket(s3, bucket: str) -> None:
    """The bucket's hardened posture: versioned, SSE-S3, every Block Public Access flag on."""
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Teardown: delete every object VERSION and delete marker (the bucket is versioned, so a plain
    delete_object only stacks a marker and delete_bucket then fails BucketNotEmpty), then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise


def _mint_user(ctx, iam, prefix: str) -> tuple[str, str]:
    """Create one tagged IAM user and register its teardown immediately. Returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_user(UserName=name, Tags=_TAGS)["User"]["Arn"]
    ctx.on_cleanup(lambda: _drop_user(iam, name))
    return name, arn


def _drop_user(iam, name: str) -> None:
    """Teardown: everything that makes DeleteUser raise DeleteConflict goes first."""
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
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise


def _mint_key(ctx, iam, user: str) -> dict:
    """An access key for ``user``, deleted on cleanup (before the user: LIFO)."""
    key = iam.create_access_key(UserName=user)["AccessKey"]
    ctx.on_cleanup(lambda: _drop_key(iam, user, key["AccessKeyId"]))
    return key


def _drop_key(iam, user: str, key_id: str) -> None:
    try:
        iam.delete_access_key(UserName=user, AccessKeyId=key_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise


def _signing_as(ctx, service: str, key: dict):
    """A client signing as the key's owner. ``ctx.client(..., creds=...)`` keeps this target's
    endpoint, region and TLS settings, so the second identity can never reach another host."""
    return ctx.client(service, creds={"aws_access_key_id": key["AccessKeyId"],
                                      "aws_secret_access_key": key["SecretAccessKey"]})


def _signed(fn, *, timeout_s=240, interval_s=3):
    """Run a call signed with a freshly minted key, retrying ONE specific refusal: S3 answers
    InvalidAccessKeyId until IAM's replica reaches the front end that serves the request -- and,
    measured on real AWS, a key that has already worked once can still draw InvalidAccessKeyId from
    another front end seconds later. Returns ("OK", result) or (code, None) for any other answer,
    which the caller asserts exactly. A key that never becomes known raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return "OK", fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code") or "NO_ERROR_CODE"
        if code != "InvalidAccessKeyId":
            return code, None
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
    """The object's bytes, or the error code (a str, which never equals a bytes body)."""
    code, body = _signed(lambda: client.get_object(Bucket=bucket, Key=key, **kw)["Body"].read())
    return body if code == "OK" else code


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
