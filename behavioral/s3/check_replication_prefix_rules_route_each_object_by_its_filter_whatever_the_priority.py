"""replication-prefix-rules-route-each-object-by-its-filter-whatever-the-priority."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-prefix-rules-route-each-object-by-its-filter-whatever-the-priority"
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


def _copier_role(ctx, iam, partition: str, role: str, source: str, targets: list[str]) -> str:
    """A role S3 assumes to copy ``source`` into ``targets``; the account may assume it to probe."""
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
             "Resource": [f"arn:{partition}:s3:::{t}/*" for t in targets]},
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


def _rules(east_arn: str, west_arn: str, east_priority: int, west_priority: int) -> list[dict]:
    return [
        {"ID": "east-feed", "Status": "Enabled", "Priority": east_priority,
         "Filter": {"Prefix": "east/"}, "DeleteMarkerReplication": {"Status": "Disabled"},
         "Destination": {"Bucket": east_arn}},
        {"ID": "west-feed", "Status": "Enabled", "Priority": west_priority,
         "Filter": {"Prefix": "west/"}, "DeleteMarkerReplication": {"Status": "Disabled"},
         "Destination": {"Bucket": west_arn}},
    ]


def _copied_home(ctx, s3, source: str, key: str, home: str, body: bytes, put_at: float) -> float:
    """``key`` completes replication and lands byte-identical in ``home``; returns seconds since put."""
    budget = _wait_budget(ctx, 400.0)
    origin = _poll(lambda: s3.head_object(Bucket=source, Key=key).get("ReplicationStatus"),
                   lambda s: s in ("COMPLETED", "FAILED"), budget, f"replication of {key!r}")
    assert origin == "COMPLETED", f"{key!r} ended with ReplicationStatus {origin!r}"
    copy = _poll(lambda: _head_status(s3, home, key), lambda h: h is not None, budget,
                 f"{key!r} appearing in the destination its prefix rule names")
    latency = time.monotonic() - put_at
    assert copy.get("ReplicationStatus") == "REPLICA", (
        f"{key!r} in its destination is marked {copy.get('ReplicationStatus')!r}"
    )
    got = s3.get_object(Bucket=home, Key=key)["Body"].read()
    assert got == body, f"{key!r} replica bytes {got!r} differ from {body!r}"
    return latency


def _never_in_other(ctx, s3, strays: dict[str, str], latency: float) -> None:
    """Each key stays out of the other rule's destination for at least 3x the measured copy latency."""
    # Absence window: three times the latency this round's own copies took on the same rules, so a
    # second copy to the wrong destination that lags the right one is still seen.
    window = max(10.0, 3.0 * latency)
    left = ctx.time_left()
    if left is not None and left - 45.0 < window:
        raise AssertionError(f"{left:.0f}s left cannot hold the {window:.0f}s absence window")
    deadline = time.monotonic() + window
    pause = window / 5.0
    while True:
        for key, other in strays.items():
            listed = _keys(s3, other)
            assert key not in listed, f"{key!r} was also copied to the other destination: {listed!r}"
            stray = _head_status(s3, other, key)
            assert stray is None, f"{key!r} is readable in the other destination: {stray!r}"
        if time.monotonic() > deadline:
            return
        time.sleep(pause)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Two replication rules whose prefix filters select disjoint keys each copy only their own keys
    to their own destination, and swapping the rules' Priority values changes nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]

    source = ctx.unique_name("sim2real-rprio-src-")
    east = ctx.unique_name("sim2real-rprio-east-")
    west = ctx.unique_name("sim2real-rprio-west-")
    role = ctx.unique_name("sim2real-rprio-role-")
    role_arn = _copier_role(ctx, iam, partition, role, source, [east, west])
    for bucket in (source, east, west):
        _versioned_bucket(ctx, s3, bucket)
    _role_usable(ctx, role_arn, source)
    east_arn = f"arn:{partition}:s3:::{east}"
    west_arn = f"arn:{partition}:s3:::{west}"

    for east_priority, west_priority, round_name in ((1, 2, "first"), (2, 1, "second")):
        s3.put_bucket_replication(
            Bucket=source,
            ReplicationConfiguration={
                "Role": role_arn, "Rules": _rules(east_arn, west_arn, east_priority, west_priority),
            },
        )
        if round_name == "first":
            ctx.on_cleanup(_teardown(lambda b=source: s3.delete_bucket_replication(Bucket=b),
                                     *_GONE_BUCKET))
        stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
        priorities = {r["ID"]: r["Priority"] for r in stored}
        assert priorities == {"east-feed": east_priority, "west-feed": west_priority}, (
            f"stored priorities are {priorities!r}"
        )
        written = {}
        for prefix, home, other in (("east/", east, west), ("west/", west, east)):
            key = f"{prefix}{round_name}.txt"
            body = f"{round_name} write under {prefix}".encode()
            s3.put_object(Bucket=source, Key=key, Body=body)
            written[key] = (home, other, body, time.monotonic())
        latency = max(
            _copied_home(ctx, s3, source, key, home, body, put_at)
            for key, (home, _, body, put_at) in written.items()
        )
        _never_in_other(ctx, s3, {key: other for key, (_, other, _, _) in written.items()}, latency)

    east_keys = _keys(s3, east)
    west_keys = _keys(s3, west)
    assert east_keys == ["east/first.txt", "east/second.txt"], f"east destination holds {east_keys!r}"
    assert west_keys == ["west/first.txt", "west/second.txt"], f"west destination holds {west_keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
