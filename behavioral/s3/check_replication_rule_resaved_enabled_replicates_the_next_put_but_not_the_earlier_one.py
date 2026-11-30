"""replication-rule-resaved-enabled-replicates-the-next-put-but-not-the-earlier-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-rule-resaved-enabled-replicates-the-next-put-but-not-the-earlier-one"
GROUP = "replication"
SERVICES = ["s3"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def _rule_config(role_arn: str, dest: str, status: str) -> dict:
    return {
        "Role": role_arn,
        "Rules": [
            {
                "ID": "all-objects",
                "Priority": 1,
                "Status": status,
                "Filter": {"Prefix": ""},
                "DeleteMarkerReplication": {"Status": "Disabled"},
                "Destination": {"Bucket": f"arn:aws:s3:::{dest}"},
            }
        ],
    }


def _head_or_code(s3, bucket: str, key: str):
    """HeadObject's response, or the HTTP status string of its error."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return str(exc.response["ResponseMetadata"]["HTTPStatusCode"])


def _source_head(s3, bucket: str, key: str) -> dict:
    """HeadObject on the source; a FAILED replication ends the wait at once."""
    head = s3.head_object(Bucket=bucket, Key=key)
    if head.get("ReplicationStatus") == "FAILED":
        raise AssertionError(f"replication of {key!r} ended FAILED, expected COMPLETED")
    return head


def _poll(ctx, read, done, *, cap_s: float):
    """``(seconds, result)`` once ``done(read())``; raises when the time it may use runs out."""
    budget = max(5.0, min(cap_s, ctx.time_left() - 45.0))
    start = time.monotonic()
    while True:
        result = read()
        if done(result):
            return time.monotonic() - start, result
        if time.monotonic() - start > budget:
            raise AssertionError(f"condition not reached in {budget:.0f}s; last read {result!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A replication rule re-saved as Enabled replicates the next PUT with no other activation
    step, while the object written under the Disabled rule is never copied and gets no status.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-rpl-src-")
    dest = ctx.unique_name("sim2real-rpl-dst-")
    role = ctx.unique_name("sim2real-rpl-role-")

    created = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = created["Role"]["Arn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
                "Resource": f"arn:aws:s3:::{source}",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetObjectVersionForReplication",
                    "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging",
                ],
                "Resource": f"arn:aws:s3:::{source}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
                "Resource": f"arn:aws:s3:::{dest}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="replicate"), "NoSuchEntity"
        )
    )

    _versioned_bucket(ctx, s3, dest)
    _versioned_bucket(ctx, s3, source)

    s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_rule_config(role_arn, dest, "Disabled")
    )
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket")
    )
    saved = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert [r["Status"] for r in saved] == ["Disabled"], f"saved rule statuses {saved!r}"

    early_body = b"written while the only rule is disabled"
    early = s3.put_object(Bucket=source, Key="early.txt", Body=early_body)
    early_head = s3.head_object(Bucket=source, Key="early.txt")
    assert "ReplicationStatus" not in early_head, (
        f"an object written under a Disabled rule carries ReplicationStatus "
        f"{early_head.get('ReplicationStatus')!r}"
    )

    # fixed-wait: IAM exposes no condition that says a new role is usable by S3, and a rule
    # enabled before the role propagates would fail the object it tries to copy.
    time.sleep(10)
    s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_rule_config(role_arn, dest, "Enabled")
    )
    saved = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert [r["Status"] for r in saved] == ["Enabled"], f"re-saved rule statuses {saved!r}"

    late_body = b"written after the rule was re-saved enabled"
    late = s3.put_object(Bucket=source, Key="late.txt", Body=late_body)
    latency, _ = _poll(
        ctx,
        lambda: _source_head(s3, source, "late.txt"),
        lambda h: h.get("ReplicationStatus") == "COMPLETED",
        cap_s=240.0,
    )
    replica = s3.get_object(Bucket=dest, Key="late.txt")
    replica_bytes = replica["Body"].read()
    assert replica_bytes == late_body, f"replica holds {replica_bytes!r}, wrote {late_body!r}"
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy reports ReplicationStatus {replica.get('ReplicationStatus')!r}"
    )
    assert replica["VersionId"] == late["VersionId"], (
        "the replica's version id differs from the source version it copies"
    )

    # The earlier object must stay uncopied for a window well past the measured latency.
    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    seen = []
    while True:
        got = _head_or_code(s3, dest, "early.txt")
        if got != "404":
            seen.append(got)
        if time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    assert seen == [], f"the object written under the Disabled rule reached the destination: {seen!r}"
    still = s3.head_object(Bucket=source, Key="early.txt")
    assert "ReplicationStatus" not in still and still["VersionId"] == early["VersionId"], (
        f"enabling the rule changed the earlier object: status "
        f"{still.get('ReplicationStatus')!r}, same version {still['VersionId'] == early['VersionId']}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
