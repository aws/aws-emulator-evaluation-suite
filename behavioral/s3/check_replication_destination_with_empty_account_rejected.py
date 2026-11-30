"""replication-destination-with-empty-account-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-destination-with-empty-account-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_EMPTY_ACCOUNT_MESSAGE = "Account must contain a valid AccountId"

# Codes S3 answers while a role created moments ago is not yet usable for replication.
_ROLE_NOT_READY = ("AccessDenied", "MalformedPolicy")


def _refusal(call) -> tuple:
    """Return ``(code, message)`` of the ClientError ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"S3 accepted a configuration it should refuse; answer: {answer!r}")


def _drop(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the codes meaning it is already gone."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _go


def _versioned_bucket(ctx, s3, name: str) -> None:
    config = {"Tags": [{"Key": "sim2real", "Value": CHECK}]}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        config["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=name, CreateBucketConfiguration=config)
    ctx.on_cleanup(_drop(lambda b=name: _wipe_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def _wipe_bucket(s3, bucket: str) -> None:
    """Remove every version and delete marker, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _replication_role(ctx, iam, source: str, target: str) -> str:
    """A role S3 may assume, allowed only to replicate from ``source`` into ``target``."""
    role = ctx.unique_name("sim2real-crr-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{source}"},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"arn:aws:s3:::{source}/*"},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": f"arn:aws:s3:::{target}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_drop(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="replicate"), "NoSuchEntity"))
    return arn


def _rules(role_arn: str, target: str, account: str) -> dict:
    return {
        "Role": role_arn,
        "Rules": [{
            "ID": "to-target",
            "Priority": 1,
            "Status": "Enabled",
            "Filter": {"Prefix": "docs/"},
            "DeleteMarkerReplication": {"Status": "Disabled"},
            "Destination": {"Bucket": f"arn:aws:s3:::{target}", "Account": account},
        }],
    }


def _put_while_role_settles(ctx, call) -> None:
    """Send the first write naming the new role, retrying only while S3 cannot use it yet."""
    deadline = time.monotonic() + max(15.0, min(90.0, ctx.time_left() - 60.0))
    pause = 1.0
    for attempt in range(1, 9):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _ROLE_NOT_READY:
                raise
            if attempt == 8 or time.monotonic() + pause > deadline:
                raise AssertionError(
                    f"S3 still answered {code!r} for the new replication role after "
                    f"{attempt} attempts") from exc
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _stored_destination(s3, bucket: str, want_account: str, ctx) -> dict:
    """Poll GetBucketReplication until the rule's destination names ``want_account``."""
    deadline = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 30.0))
    last = None
    while True:
        try:
            rules = s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
            last = rules
            if len(rules) == 1 and rules[0]["Destination"].get("Account") == want_account:
                return rules[0]["Destination"]
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stored replication never showed the expected rule; last {last!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication destination whose Account element is empty is refused with InvalidArgument,
    while the same rule naming the bucket owner's account is stored, and stays stored.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    source = ctx.unique_name("sim2real-crr-src-")
    target = ctx.unique_name("sim2real-crr-dst-")
    # The role is made first so that its teardown runs after both buckets are gone.
    role_arn = _replication_role(ctx, iam, source, target)
    _versioned_bucket(ctx, s3, source)
    _versioned_bucket(ctx, s3, target)

    _put_while_role_settles(ctx, lambda: s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_rules(role_arn, target, ctx.account)))
    stored = _stored_destination(s3, source, ctx.account, ctx)
    assert stored["Bucket"] == f"arn:aws:s3:::{target}", (
        f"stored destination bucket is {stored['Bucket']!r}, expected the target bucket's ARN"
    )

    got = _refusal(lambda: s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_rules(role_arn, target, "")))
    assert got == ("InvalidArgument", _EMPTY_ACCOUNT_MESSAGE), (
        f"an empty destination Account should be refused as "
        f"('InvalidArgument', {_EMPTY_ACCOUNT_MESSAGE!r}); got {got!r}"
    )

    after = _stored_destination(s3, source, ctx.account, ctx)
    assert after == stored, f"the refused write changed the stored destination to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
