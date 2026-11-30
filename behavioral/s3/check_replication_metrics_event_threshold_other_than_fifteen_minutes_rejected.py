"""replication-metrics-event-threshold-other-than-fifteen-minutes-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-metrics-event-threshold-other-than-fifteen-minutes-rejected"
GROUP = "replication"
SERVICES = ["s3", "iam"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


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
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every version and delete marker of ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=name: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _replication_role(ctx, iam, source: str, dest: str) -> str:
    name = ctx.unique_name("sim2real-rtc-role-")
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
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
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"), "NoSuchEntity")
    )
    return role["Arn"]


def _config(role_arn: str, dest: str, threshold_minutes: int) -> dict:
    return {
        "Role": role_arn,
        "Rules": [
            {
                "ID": "rtc",
                "Priority": 1,
                "Status": "Enabled",
                "Filter": {},
                "DeleteMarkerReplication": {"Status": "Disabled"},
                "Destination": {
                    "Bucket": f"arn:aws:s3:::{dest}",
                    "ReplicationTime": {"Status": "Enabled", "Time": {"Minutes": 15}},
                    "Metrics": {"Status": "Enabled", "EventThreshold": {"Minutes": threshold_minutes}},
                },
            }
        ],
    }


def _put_with_propagation(ctx, fn) -> None:
    """Call ``fn`` until a freshly created role stops reading as invalid, bounded by the budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(10.0, min(90.0, (left if left is not None else 90.0) - 20.0))
    delay = 1.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    fn()


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """PutBucketReplication refuses replication metrics whose EventThreshold is not 15 minutes and
    stores nothing; the same rule with an EventThreshold of 15 minutes is accepted and read back.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = _versioned_bucket(ctx, s3, "sim2real-rtc-src-")
    dest = _versioned_bucket(ctx, s3, "sim2real-rtc-dst-")
    role_arn = _replication_role(ctx, iam, source, dest)

    # One threshold on each side of 15, so refusing only shorter or only longer windows fails.
    for minutes in (10, 20):
        got = _refusal(
            lambda m=minutes: s3.put_bucket_replication(
                Bucket=source, ReplicationConfiguration=_config(role_arn, dest, m)
            )
        )
        assert got == ("InvalidArgument", "Invalid event threshold minute value"), (
            f"an EventThreshold of {minutes} minutes gave {got!r}"
        )

        absent = _refusal(lambda: s3.get_bucket_replication(Bucket=source))
        assert absent == (
            "ReplicationConfigurationNotFoundError",
            "The replication configuration was not found",
        ), (
            f"after the refused {minutes}-minute put, GetBucketReplication answered {absent!r}, "
            "expected no configuration"
        )

    _put_with_propagation(
        ctx,
        lambda: s3.put_bucket_replication(
            Bucket=source, ReplicationConfiguration=_config(role_arn, dest, 15)
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: s3.delete_bucket_replication(Bucket=source),
            "NoSuchBucket",
        )
    )
    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert [r["ID"] for r in rules] == ["rtc"], f"stored rules are {[r.get('ID') for r in rules]!r}"
    stored = rules[0]["Destination"]
    assert stored["Metrics"] == {"Status": "Enabled", "EventThreshold": {"Minutes": 15}}, (
        f"stored Metrics is {stored.get('Metrics')!r}"
    )
    assert stored["ReplicationTime"] == {"Status": "Enabled", "Time": {"Minutes": 15}}, (
        f"stored ReplicationTime is {stored.get('ReplicationTime')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
