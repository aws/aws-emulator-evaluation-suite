"""replication-time-control-without-metrics-event-threshold-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-time-control-without-metrics-event-threshold-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _drop_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=name, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=name)


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _replication_role(ctx, iam, src: str, dst: str) -> str:
    """A role S3 may assume that can read ``src`` and replicate into ``dst``."""
    role = ctx.unique_name("sim2real-rtc-role-")[:64]
    policy = "replicate-own-buckets"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
                "Resource": f"arn:aws:s3:::{src}",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetObjectVersionForReplication",
                    "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging",
                ],
                "Resource": f"arn:aws:s3:::{src}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
                "Resource": f"arn:aws:s3:::{dst}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(grants))
    return arn


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)[:63].lower()
    _make_bucket(ctx, s3, name)
    ctx.on_cleanup(_teardown(lambda n=name: _drop_bucket(s3, n), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _accept_when_role_visible(ctx, fn) -> None:
    """Run ``fn``; a just-created role may not be visible yet, so retry a bounded few times."""
    deadline = time.monotonic() + max(5.0, min(60.0, ctx.time_left() - 60.0))
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidArgument", "AccessDenied") or "role" not in str(exc).lower():
                raise
            if attempt == 7 or time.monotonic() > deadline:
                raise
        time.sleep(min(2.0 * (attempt + 1), 8.0))


def _rule(dst: str, metrics: dict) -> dict:
    return {
        "ID": "rtc",
        "Priority": 1,
        "Status": "Enabled",
        "Filter": {"Prefix": ""},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {
            "Bucket": f"arn:aws:s3:::{dst}",
            "ReplicationTime": {"Status": "Enabled", "Time": {"Minutes": 15}},
            "Metrics": metrics,
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A rule with S3 Replication Time Control whose Metrics lacks an EventThreshold is refused and
    stores nothing; the same rule with EventThreshold of 15 minutes is accepted and reads back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    src = _versioned_bucket(ctx, s3, "sim2real-rtc-src-")
    dst = _versioned_bucket(ctx, s3, "sim2real-rtc-dst-")
    role_arn = _replication_role(ctx, iam, src, dst)

    def put(metrics: dict):
        return s3.put_bucket_replication(
            Bucket=src,
            ReplicationConfiguration={"Role": role_arn, "Rules": [_rule(dst, metrics)]},
        )

    got = _refusal(lambda: put({"Status": "Enabled"}))
    assert got == ("InvalidArgument", "ReplicationMetrics must contain an event threshold"), (
        f"Metrics without EventThreshold beside ReplicationTime answered {got!r}"
    )

    absent = _refusal(lambda: s3.get_bucket_replication(Bucket=src))
    assert absent == (
        "ReplicationConfigurationNotFoundError", "The replication configuration was not found"
    ), (
        f"after the refused put, GetBucketReplication answered {absent!r}; no rule should be stored"
    )

    _accept_when_role_visible(ctx, lambda: put({"Status": "Enabled", "EventThreshold": {"Minutes": 15}}))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_replication(Bucket=src), "NoSuchBucket"))

    stored = s3.get_bucket_replication(Bucket=src)["ReplicationConfiguration"]
    assert stored["Role"] == role_arn, "the stored Role is not the role the rule was put with"
    rules = stored["Rules"]
    assert len(rules) == 1, f"expected one stored rule, got {len(rules)}"
    dest = rules[0]["Destination"]
    assert dest["Bucket"] == f"arn:aws:s3:::{dst}", f"stored destination {dest['Bucket']!r}"
    assert dest.get("Metrics") == {"Status": "Enabled", "EventThreshold": {"Minutes": 15}}, (
        f"stored Metrics {dest.get('Metrics')!r}; expected Enabled with a 15-minute threshold"
    )
    assert dest.get("ReplicationTime") == {"Status": "Enabled", "Time": {"Minutes": 15}}, (
        f"stored ReplicationTime {dest.get('ReplicationTime')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
