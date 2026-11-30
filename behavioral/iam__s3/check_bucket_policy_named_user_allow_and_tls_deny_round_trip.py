"""bucket-policy-named-user-allow-and-tls-deny-round-trip."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "bucket-policy-named-user-allow-and-tls-deny-round-trip"
GROUP = "policy-round-trip"
SERVICES = ["iam", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetBucketPolicy round-trips a TLS-deny plus named-user-allow policy losslessly (Sids, order,
    user ARN principal, actions, resources, nested Bool condition), and GetBucketPolicyStatus
    reports it not public: a Principal "*" that only denies is not a public grant.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    est = _build_estate(ctx, s3, iam)
    bucket = est["bucket"]

    got = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert got.get("Version") == "2012-10-17", f"policy Version came back as {got.get('Version')!r}"
    stmts = got.get("Statement")
    assert isinstance(stmts, list) and len(stmts) == 2, (
        f"the policy holds two statements; GetBucketPolicy returned {stmts!r}"
    )
    assert [s.get("Sid") for s in stmts] == ["DenyInsecureTransport", "AllowDevProfileRead"], (
        f"statement order/Sids changed: {[s.get('Sid') for s in stmts]!r}"
    )
    deny, allow = stmts
    assert deny.get("Condition") == {"Bool": {"aws:SecureTransport": "false"}}, (
        f"the enforceSSL condition must survive as a nested Bool block; got {deny.get('Condition')!r}"
    )
    assert (deny.get("Effect"), deny.get("Principal"), deny.get("Action")) == (
        "Deny", {"AWS": "*"}, "s3:*"), (
        f"the Deny statement's effect/principal/action came back as "
        f"{(deny.get('Effect'), deny.get('Principal'), deny.get('Action'))!r}"
    )
    assert allow.get("Principal") == {"AWS": est["dev_arn"]}, (
        f"the grant must name the DEV user's ARN {est['dev_arn']!r}; got {allow.get('Principal')!r}"
    )
    assert allow.get("Action") == ["s3:GetObject", "s3:ListBucket"], (
        f"granted actions came back as {allow.get('Action')!r}"
    )
    assert allow.get("Resource") == [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"], (
        f"granted resources came back as {allow.get('Resource')!r}"
    )
    assert est["stg_arn"] not in json.dumps(got), (
        f"the STAGING user is not referenced by the policy, yet its ARN appears in {got!r}"
    )

    status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
    assert status == {"IsPublic": False}, (
        f"a deny-only wildcard plus a named-user grant is not public; PolicyStatus is {status!r}"
    )


_SEED_KEY = "test-data.json"


def _seed_body() -> bytes:
    """A small timestamped JSON document seeded into the bucket."""
    return json.dumps({
        "message": "Profile access test file",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "testData": {"id": 1, "status": "active"},
    }).encode()


def _estate_policy(bucket: str, dev_arn: str) -> dict:
    """An enforce-SSL Deny plus one named-user read grant."""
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
    """One hardened bucket with a seeded object, a DEV user the bucket policy names, and a STAGING
    user it does not; neither user gets an identity policy."""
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


def _code(fn) -> str:
    """The AWS error code of a call that must be refused; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code") or "NO_ERROR_CODE"
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


def _outcome(fn) -> str:
    """``"OK"`` on success, else the AWS error code."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code") or "NO_ERROR_CODE"
    return "OK"


def _poll(probe, predicate, *, timeout_s, interval_s, description):
    """Bounded poll that raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")


def _create_bucket(ctx, s3, bucket: str) -> None:
    """Create the bucket in the target region."""
    # CreateBucket refuses a us-east-1 LocationConstraint and requires one everywhere else.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.get_waiter("bucket_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})


def _harden_bucket(s3, bucket: str) -> None:
    """Versioned, SSE-S3, every Block Public Access flag on."""
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket (versioned buckets otherwise
    fail DeleteBucket with BucketNotEmpty)."""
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
    """Create one IAM user and register its teardown immediately. Returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_user(UserName=name)["User"]["Arn"]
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
    """A client signing as the key's owner, on this target's endpoint, region and TLS settings."""
    return ctx.client(service, creds={"aws_access_key_id": key["AccessKeyId"],
                                      "aws_secret_access_key": key["SecretAccessKey"]})


def _signed(fn, *, timeout_s=240, interval_s=3):
    """Run a call signed with a fresh key, retrying InvalidAccessKeyId while the key propagates to
    S3 front ends (even after a first success). Returns ("OK", result) or (code, None)."""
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
