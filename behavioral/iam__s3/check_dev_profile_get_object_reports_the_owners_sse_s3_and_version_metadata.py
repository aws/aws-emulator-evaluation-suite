"""dev-profile-get-object-reports-the-owners-sse-s3-and-version-metadata."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "dev-profile-get-object-reports-the-owners-sse-s3-and-version-metadata"
GROUP = "auth_enforcement"
SERVICES = ["iam", "s3"]
_TAGS = [{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real", "Value": CHECK}]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Signed as the DEV user -- granted only through the bucket policy, with no identity policy of
    its own -- GetObject on the seeded object reports the same ServerSideEncryption and VersionId as
    the owner's HeadObject: the metadata belongs to the object, not the reader's privilege.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    est = _build_estate(ctx, s3, iam)
    bucket = est["bucket"]

    owner_head = s3.head_object(Bucket=bucket, Key=_SEED_KEY)
    assert owner_head.get("ServerSideEncryption") == "AES256", (
        f"the owner's HeadObject must show the bucket default SSE-S3; got "
        f"{owner_head.get('ServerSideEncryption')!r}"
    )
    assert owner_head.get("VersionId") == est["version"] and est["version"] not in (None, "null"), (
        f"a versioned bucket mints a real version id; PutObject said {est['version']!r}, HeadObject "
        f"says {owner_head.get('VersionId')!r}"
    )

    attached = iam.list_attached_user_policies(UserName=est["dev"])["AttachedPolicies"]
    inline = iam.list_user_policies(UserName=est["dev"])["PolicyNames"]
    groups = iam.list_groups_for_user(UserName=est["dev"])["Groups"]
    assert (attached, inline, groups) == ([], [], []), (
        f"the DEV user must hold no identity grant of its own, so the read below can only come from "
        f"the bucket policy; attached={attached!r} inline={inline!r} groups={groups!r}"
    )

    as_dev = _signing_as(ctx, "s3", _mint_key(ctx, iam, est["dev"]))
    dev_get = _poll(
        lambda: _get_as(as_dev, bucket, _SEED_KEY),
        lambda r: isinstance(r, dict),
        timeout_s=240, interval_s=4,
        description="the bucket policy alone authorizes the DEV user's GetObject",
    )
    dev_get["Body"].read()
    assert dev_get.get("ServerSideEncryption") == owner_head.get("ServerSideEncryption"), (
        f"the DEV user's GetObject reports ServerSideEncryption="
        f"{dev_get.get('ServerSideEncryption')!r}, the owner's HeadObject reports "
        f"{owner_head.get('ServerSideEncryption')!r}"
    )
    assert dev_get.get("VersionId") == owner_head.get("VersionId"), (
        f"the DEV user's GetObject reports VersionId={dev_get.get('VersionId')!r}, the owner's "
        f"HeadObject reports {owner_head.get('VersionId')!r}"
    )


_SEED_KEY = "test-data.json"


def _seed_body() -> bytes:
    """The one object the carved-away BucketDeployment uploads: a small JSON document whose shape is
    the scenario CDK app's (`Source.jsonData('test-data.json', content)`), timestamped at run time
    exactly as the CDK app timestamps it at synth time."""
    return json.dumps({
        "message": "Profile access test file",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "testData": {"id": 1, "status": "active"},
    }).encode()


def _estate_policy(bucket: str, dev_arn: str) -> dict:
    """The carved bucket policy: CDK's `enforceSSL: true` Deny plus the task's one named grant."""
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
    """The carved s3_8hdgte56j stack, minted under ctx.unique_name: one hardened bucket holding the
    seeded JSON object, and a DEV user the bucket policy names with no identity policy of its own."""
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
    """The CDK bucket's declared posture: versioned and SSE-S3, so the metadata under test exists."""
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Teardown: delete every object VERSION and delete marker (the bucket is versioned, so a plain
    delete_object only stacks a marker and delete_bucket then fails BucketNotEmpty), then the bucket.
    A failed delete RAISES; only NoSuchBucket means the work is already done."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}
                                            ).get("Errors")
                if failed:
                    raise AssertionError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise


def _mint_user(ctx, iam, prefix: str) -> tuple[str, str]:
    """Create one IAM user and register its teardown immediately. Returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_user(UserName=name, Tags=_TAGS)["User"]["Arn"]
    ctx.on_cleanup(lambda: _drop_user(iam, name))
    return name, arn


def _drop_user(iam, name: str) -> None:
    """Teardown: everything that makes DeleteUser raise DeleteConflict goes first. A failed step
    RAISES; only NoSuchEntity means the work is already done."""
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
    """A failed delete RAISES; only NoSuchEntity means the key is already gone."""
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


def _get_as(client, bucket: str, key: str):
    """The full GetObject response (headers included), or the error code string on refusal."""
    code, resp = _signed(lambda: client.get_object(Bucket=bucket, Key=key))
    return resp if code == "OK" else code


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
