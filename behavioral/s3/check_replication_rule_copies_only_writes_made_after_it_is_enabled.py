"""replication-rule-copies-only-writes-made-after-it-is-enabled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-rule-copies-only-writes-made-after-it-is-enabled"
GROUP = "replication"
SERVICES = ["s3"]

_GONE_BUCKET = ("NoSuchBucket",)
_GONE_ROLE = ("NoSuchEntity",)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _wait_budget(ctx, cap: float) -> float:
    """Seconds a wait may take: at most ``cap``, never past the check's own budget, floor 5 s."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 45.0))


def _purge_and_drop(s3, bucket: str) -> None:
    """Delete every version and marker in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, name: str) -> None:
    """Create a tagged, versioning-enabled bucket in the check's Region and register its delete."""
    args = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=name: _purge_and_drop(s3, b), *_GONE_BUCKET))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _copier_role(ctx, iam, partition: str, role: str, source: str, target: str) -> str:
    """A role S3 assumes to copy ``source`` into ``target``; the account may assume it to probe."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
             "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), *_GONE_ROLE))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket", "s3:GetBucketVersioning"],
             "Resource": [f"arn:{partition}:s3:::{source}"]},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": [f"arn:{partition}:s3:::{source}/*"]},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": [f"arn:{partition}:s3:::{target}/*"]},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="copy-objects", PolicyDocument=json.dumps(grants))
    return arn


def _role_usable(ctx, role_arn: str, source: str) -> None:
    """Wait until the new role can be assumed and its grant is honoured, so no copy runs early."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    pause = 1.0
    for _ in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="ready")["Credentials"]
            probe = ctx.client("s3", creds={
                "aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"],
            })
            probe.get_bucket_versioning(Bucket=source)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "InvalidClientTokenId"):
                raise
            if time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("the new replication role never became usable within 10 attempts")


def _poll(probe, done, budget_s: float, what: str):
    """Call ``probe`` until ``done(result)``; raise naming ``what`` when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _head_status(s3, bucket: str, key: str):
    try:
        return s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return None
        raise


def _keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _rule(dest_arn: str, status: str) -> dict:
    return {
        "ID": "copy-all",
        "Status": status,
        "Priority": 1,
        "Filter": {"Prefix": ""},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {"Bucket": dest_arn},
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A replication rule copies nothing while Disabled and starts copying the moment it is saved
    Enabled: the next write reaches the destination, and the object written while the rule was
    disabled is never marked for replication nor copied.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]

    source = ctx.unique_name("sim2real-rlon-src-")
    target = ctx.unique_name("sim2real-rlon-dst-")
    role = ctx.unique_name("sim2real-rlon-role-")
    role_arn = _copier_role(ctx, iam, partition, role, source, target)
    _versioned_bucket(ctx, s3, source)
    _versioned_bucket(ctx, s3, target)
    _role_usable(ctx, role_arn, source)
    dest_arn = f"arn:{partition}:s3:::{target}"

    s3.put_bucket_replication(
        Bucket=source,
        ReplicationConfiguration={"Role": role_arn, "Rules": [_rule(dest_arn, "Disabled")]},
    )
    ctx.on_cleanup(_teardown(lambda b=source: s3.delete_bucket_replication(Bucket=b),
                             *_GONE_BUCKET))
    saved = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert [r["Status"] for r in saved] == ["Disabled"], f"stored rules read back as {saved!r}"

    dormant_key = "batch/written-while-disabled.txt"
    dormant_body = b"written while the rule was disabled"
    s3.put_object(Bucket=source, Key=dormant_key, Body=dormant_body)
    dormant_head = s3.head_object(Bucket=source, Key=dormant_key)
    assert "ReplicationStatus" not in dormant_head, (
        f"a write under a disabled rule was marked {dormant_head.get('ReplicationStatus')!r}"
    )

    s3.put_bucket_replication(
        Bucket=source,
        ReplicationConfiguration={"Role": role_arn, "Rules": [_rule(dest_arn, "Enabled")]},
    )
    saved = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert [r["Status"] for r in saved] == ["Enabled"], f"stored rules read back as {saved!r}"

    live_key = "batch/written-after-enable.txt"
    live_body = f"written after enabling the rule on {source}".encode()
    s3.put_object(Bucket=source, Key=live_key, Body=live_body)
    budget = _wait_budget(ctx, 600.0)
    started = time.monotonic()
    copy = _poll(lambda: _head_status(s3, target, live_key), lambda h: h is not None, budget,
                 "the post-enable write appearing in the destination")
    latency = time.monotonic() - started
    assert copy.get("ReplicationStatus") == "REPLICA", (
        f"destination object ReplicationStatus is {copy.get('ReplicationStatus')!r}"
    )
    copied = s3.get_object(Bucket=target, Key=live_key)["Body"].read()
    assert copied == live_body, f"replica bytes {copied!r} differ from the written {live_body!r}"
    origin = _poll(lambda: s3.head_object(Bucket=source, Key=live_key).get("ReplicationStatus"),
                   lambda s: s in ("COMPLETED", "FAILED"), budget, "source replication status")
    assert origin == "COMPLETED", f"the post-enable write's ReplicationStatus ended {origin!r}"

    # The dormant object must stay unreplicated for well past the time the live copy took.
    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    while True:
        late = _head_status(s3, target, dormant_key)
        assert late is None, f"the object written while disabled was copied: {late!r}"
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    dormant_head = s3.head_object(Bucket=source, Key=dormant_key)
    assert "ReplicationStatus" not in dormant_head, (
        f"enabling the rule marked the earlier write {dormant_head.get('ReplicationStatus')!r}"
    )
    listed = _keys(s3, target)
    assert listed == [live_key], f"destination holds {listed!r}, expected only the post-enable write"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
