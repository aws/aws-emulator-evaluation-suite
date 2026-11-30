"""replication-object-written-while-rule-disabled-stays-unreplicated."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-object-written-while-rule-disabled-stays-unreplicated"
GROUP = "replication"
SERVICES = ["s3"]

_RULE_ID = "mirror-everything"


def _gone(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return undo


def _empty(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    create = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: _empty(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _role(ctx, source: str, dest: str) -> str:
    """The role S3 assumes to copy from ``source`` to ``dest``, with an inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-srr-")
    part = iam.meta.partition
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    made = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": f"arn:{part}:s3:::{source}"},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"arn:{part}:s3:::{source}/*"},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": f"arn:{part}:s3:::{dest}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="copy", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="copy"), "NoSuchEntity"
    ))
    return made["Role"]["Arn"]


def _config(role_arn: str, dest: str, part: str, status: str) -> dict:
    return {
        "Role": role_arn,
        "Rules": [{
            "ID": _RULE_ID,
            "Priority": 1,
            "Status": status,
            "Filter": {},
            "DeleteMarkerReplication": {"Status": "Disabled"},
            "Destination": {"Bucket": f"arn:{part}:s3:::{dest}"},
        }],
    }


def _deadline(ctx, share: float, floor: float) -> float:
    return time.monotonic() + max(floor, ctx.time_left() * share)


def _status(s3, bucket: str, key: str):
    return s3.head_object(Bucket=bucket, Key=key).get("ReplicationStatus")


def _wait_completed(ctx, s3, source: str, dest: str, key: str) -> float:
    """Seconds until ``key`` reads COMPLETED at the source and is readable at ``dest``."""
    start = time.monotonic()
    until = _deadline(ctx, 0.3, 30.0)
    while True:
        status = _status(s3, source, key)
        if status == "COMPLETED":
            s3.head_object(Bucket=dest, Key=key)
            return time.monotonic() - start
        assert status == "PENDING", f"{key!r} reports ReplicationStatus {status!r} at the source"
        assert time.monotonic() < until, f"{key!r} was still PENDING when the wait ran out"
        time.sleep(2.0)


def _write_until(ctx, s3, source: str, dest: str, stem: str, marked: bool) -> str:
    """Write ``stem``-N objects until one's ReplicationStatus presence equals ``marked``.

    A rule change takes effect on new writes after a short propagation; any earlier object that
    the previous rule still marked is waited to COMPLETED so no copy is left in flight.
    """
    until = _deadline(ctx, 0.2, 20.0)
    for n in range(10):
        key = f"{stem}-{n}.txt"
        s3.put_object(Bucket=source, Key=key, Body=f"{stem} {n}\n".encode())
        has = _status(s3, source, key) is not None
        if has == marked:
            return key
        if has:
            _wait_completed(ctx, s3, source, dest, key)
        assert time.monotonic() < until, f"the rule change never reached new writes of {stem!r}"
        time.sleep(2.0)
    raise AssertionError(f"ten writes of {stem!r} never saw the rule change take effect")


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An object written while its replication rule is disabled is not copied once it is re-enabled.

    Objects written before the pause and after the resume replicate; the paused one never does.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/disable-replication.html
    """
    s3 = ctx.client("s3")
    part = ctx.client("iam").meta.partition
    source = _versioned_bucket(ctx, s3, "sim2real-behav-srrs-")
    dest = _versioned_bucket(ctx, s3, "sim2real-behav-srrd-")
    role_arn = _role(ctx, source, dest)

    enabled = _config(role_arn, dest, part, "Enabled")
    until = _deadline(ctx, 0.15, 30.0)
    while True:
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=enabled)
            break
        except ClientError as exc:
            # A new role can be refused until IAM has propagated it; there is no read for that.
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() > until:
                raise
            time.sleep(2.0)
    ctx.on_cleanup(_gone(
        lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"
    ))
    # fixed-wait: IAM propagation of the new role to the replication engine has no read to poll.
    time.sleep(4.0)

    before = "before-pause.txt"
    s3.put_object(Bucket=source, Key=before, Body=b"written while enabled\n")
    latency = _wait_completed(ctx, s3, source, dest, before)

    s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_config(role_arn, dest, part, "Disabled")
    )
    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert [(r["ID"], r["Status"]) for r in rules] == [(_RULE_ID, "Disabled")], (
        f"after disabling, the rules read {[(r['ID'], r['Status']) for r in rules]!r}"
    )
    paused = _write_until(ctx, s3, source, dest, "paused", marked=False)

    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=enabled)
    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert [(r["ID"], r["Status"]) for r in rules] == [(_RULE_ID, "Enabled")], (
        f"after re-enabling, the rules read {[(r['ID'], r['Status']) for r in rules]!r}"
    )
    resumed = _write_until(ctx, s3, source, dest, "resumed", marked=True)
    _wait_completed(ctx, s3, source, dest, resumed)

    # The resumed object already crossed; hold the paused one's absence a while longer still.
    window = time.monotonic() + max(10.0, 3.0 * latency)
    while True:
        status = _status(s3, source, paused)
        assert status is None, (
            f"the object written while the rule was disabled now reports ReplicationStatus "
            f"{status!r}"
        )
        try:
            s3.head_object(Bucket=dest, Key=paused)
            raise AssertionError(
                "the object written while the rule was disabled appeared in the destination"
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            assert code == "404", f"reading the paused object at the destination answered {code!r}"
        if time.monotonic() >= window:
            break
        time.sleep(2.0)

    copied = {
        v["Key"]
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=dest)
        for v in page.get("Versions", [])
    }
    assert before in copied and resumed in copied and paused not in copied, (
        f"the destination holds {sorted(copied)!r}; expected the pre-pause and resumed objects "
        f"and not the paused one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
