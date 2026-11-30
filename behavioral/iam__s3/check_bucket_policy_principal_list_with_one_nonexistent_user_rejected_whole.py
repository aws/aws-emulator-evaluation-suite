"""bucket-policy-principal-list-with-one-nonexistent-user-rejected-whole."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "bucket-policy-principal-list-with-one-nonexistent-user-rejected-whole"
GROUP = "policy-validation"
SERVICES = ["iam", "s3"]


def _principals(policy: dict, sid: str) -> set:
    """The AWS principals of statement ``sid``, as a set whether stored as a string or a list."""
    found = [s for s in policy["Statement"] if s.get("Sid") == sid]
    assert len(found) == 1, f"exactly one statement {sid!r} must be stored; got {found!r}"
    aws = found[0]["Principal"]["AWS"]
    return {aws} if isinstance(aws, str) else set(aws)


def _normalized_statements(policy_text: str) -> list:
    """The policy's statements with every multi-valued ``Principal.AWS`` list sorted: S3 does not
    keep that array's element order stable across reads of the same unchanged policy."""
    statements = json.loads(policy_text)["Statement"]
    for stmt in statements:
        aws = stmt.get("Principal", {}).get("AWS")
        if isinstance(aws, list):
            stmt["Principal"]["AWS"] = sorted(aws)
    return statements


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Principal list naming one real user and one nonexistent user is refused MalformedPolicy as a whole.

    S3 resolves every principal in the list, so the real user is not granted either and the policy in force is kept.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _make_bucket(ctx, s3, "sim2real-bap-")
    _, dev_arn = _mint_user(ctx, iam, "sim2real-bap-dev-")
    _, stg_arn = _mint_user(ctx, iam, "sim2real-bap-stg-")
    ghost = f"arn:aws:iam::{ctx.account}:user/" + ctx.unique_name("sim2real-bap-ghost-")

    def policy(principals: list) -> dict:
        return {"Version": "2012-10-17", "Statement": [{
            "Sid": "ProfileRead", "Effect": "Allow", "Principal": {"AWS": principals},
            "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}

    # Positive control: the same two-principal shape naming two real users is accepted. Right after
    # the users are minted, S3 may echo a principal by its unique id until the ARN resolves; poll
    # for that resolution so the control asserts the steady-state representation, not the race.
    _put_bucket_policy(s3, bucket, policy([dev_arn, stg_arn]))
    before = _poll(
        lambda: s3.get_bucket_policy(Bucket=bucket)["Policy"],
        lambda doc: _principals(json.loads(doc), "ProfileRead") == {dev_arn, stg_arn},
        timeout_s=120, interval_s=4,
        description="the accepted policy resolves both principals to their ARNs")
    granted = _principals(json.loads(before), "ProfileRead")
    assert granted == {dev_arn, stg_arn}, (
        f"the accepted list must be stored naming both real users; got {len(granted)} principal(s), "
        f"dev present {dev_arn in granted}, staging present {stg_arn in granted}"
    )

    got = _error(lambda: s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps(policy([stg_arn, ghost]))))
    assert got == ("MalformedPolicy", "Invalid principal in policy"), (
        f"a list holding one nonexistent user must be refused ('MalformedPolicy', 'Invalid "
        f"principal in policy'); got {got!r}"
    )

    after = s3.get_bucket_policy(Bucket=bucket)["Policy"]
    kept = _principals(json.loads(after), "ProfileRead")
    assert _normalized_statements(after) == _normalized_statements(before) and kept == {
        dev_arn, stg_arn}, (
        f"the refused write must leave the accepted policy statement unchanged (S3 does not "
        f"promise Principal.AWS array order across reads, so compare it as a set); stored now "
        f"names {len(kept)} principal(s), ghost present {ghost in kept}, statements equal "
        f"{_normalized_statements(after) == _normalized_statements(before)}"
    )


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
