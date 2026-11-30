"""replication-rule-level-prefix-copies-only-keys-beginning-with-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-rule-level-prefix-copies-only-keys-beginning-with-it"
GROUP = "replication-filter"
SERVICES = ["s3"]

_PREFIX = "reports/"
_COPIED = {"reports/2024/summary.csv": b"total,42\n", "reports/index.txt": b"listing\n"}
_KEPT = {"drafts/reports/plan.csv": b"plan\n", "Reports/upper.csv": b"case\n", "report.csv": b"near\n"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 45.0))


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    spec = {"Bucket": name}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _purge(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _role_for(ctx, iam, source: str, dest: str) -> str:
    role = ctx.unique_name("sim2real-s3copy-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{source}"},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"arn:aws:s3:::{source}/*"},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": f"arn:aws:s3:::{dest}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="copy-reports", PolicyDocument=json.dumps(grants))
    return arn


def _dest_keys(s3, dest: str) -> list:
    return sorted(
        o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=dest)
        for o in page.get("Contents", [])
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A V1 replication rule whose Prefix sits on the rule copies every new object whose key begins
    with it to the destination as a REPLICA, and leaves keys that do not begin with it uncopied.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ReplicationRule.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = _versioned_bucket(ctx, s3, "sim2real-repsrc-")
    dest = _versioned_bucket(ctx, s3, "sim2real-repdst-")
    role_arn = _role_for(ctx, iam, source, dest)

    config = {
        "Role": role_arn,
        "Rules": [{"ID": "copy-reports", "Prefix": _PREFIX, "Status": "Enabled",
                   "Destination": {"Bucket": f"arn:aws:s3:::{dest}"}}],
    }
    # A new role can be refused until IAM has propagated it; retry a bounded number of times.
    stop = time.monotonic() + _budget(ctx, 90.0)
    for attempt in range(8):
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidRequest", "AccessDenied"):
                raise
            if attempt == 7 or time.monotonic() > stop:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"))
    # fixed-wait: IAM role propagation exposes no condition to poll, and replication assumes the
    # role only once objects arrive, so it gets a short head start before the first write.
    time.sleep(15)

    rule = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"][0]
    assert rule.get("Prefix") == _PREFIX and "Filter" not in rule, (
        f"GetBucketReplication returned rule {rule!r}, expected the rule-level Prefix {_PREFIX!r}"
    )

    for key, body in {**_COPIED, **_KEPT}.items():
        s3.put_object(Bucket=source, Key=key, Body=body)

    started = time.monotonic()
    stop = started + _budget(ctx, 600.0)
    pending = dict.fromkeys(_COPIED)
    while True:
        for key in [k for k, v in pending.items() if v != "COMPLETED"]:
            pending[key] = s3.head_object(Bucket=source, Key=key).get("ReplicationStatus")
        if all(v == "COMPLETED" for v in pending.values()) or time.monotonic() > stop:
            break
        time.sleep(2.0)
    latency = time.monotonic() - started
    assert all(v == "COMPLETED" for v in pending.values()), (
        f"source replication status of the matching keys: {pending!r}, expected COMPLETED"
    )

    # Read once the matching keys have replicated, so a target that queues every key shows it.
    for key in _KEPT:
        status = s3.head_object(Bucket=source, Key=key).get("ReplicationStatus")
        assert status is None, (
            f"{key!r} does not begin with {_PREFIX!r} but its source copy reports "
            f"replication status {status!r}"
        )

    for key, body in _COPIED.items():
        replica = s3.get_object(Bucket=dest, Key=key)
        assert replica.get("ReplicationStatus") == "REPLICA", (
            f"destination copy of {key!r} reports status {replica.get('ReplicationStatus')!r}"
        )
        got = replica["Body"].read()
        assert got == body, f"destination copy of {key!r} holds {got!r}, expected {body!r}"

    window = max(10.0, 3.0 * latency)
    hold = time.monotonic() + min(window, _budget(ctx, window))
    seen = _dest_keys(s3, dest)
    while time.monotonic() < hold and set(seen) <= set(_COPIED):
        time.sleep(2.0)
        seen = _dest_keys(s3, dest)
    assert seen == sorted(_COPIED), (
        f"the destination lists {seen!r}; only the keys beginning with {_PREFIX!r} belong there"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
