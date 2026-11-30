"""replication-time-minutes-other-than-fifteen-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-time-minutes-other-than-fifteen-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_TAG = {"Key": "sim2real", "Value": "replication-time-minutes"}


def _gone_ok(undo, *codes):
    """A teardown that treats only the named not-found codes as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was accepted, answering {out!r}")


def _versioned_bucket(ctx, s3, name):
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def _replication_role(ctx, iam, source, destination):
    """A role S3 may assume, allowed to replicate from ``source`` into ``destination`` only."""
    name = ctx.unique_name("sim2real-rtc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    permissions = {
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
             "Resource": f"arn:aws:s3:::{destination}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"), "NoSuchEntity"))
    return arn


def _rule(rule_id, priority, prefix, destination_arn, rtc_minutes=None):
    destination = {"Bucket": destination_arn}
    if rtc_minutes is not None:
        destination["ReplicationTime"] = {"Status": "Enabled", "Time": {"Minutes": rtc_minutes}}
        destination["Metrics"] = {"Status": "Enabled", "EventThreshold": {"Minutes": 15}}
    return {
        "ID": rule_id, "Priority": priority, "Status": "Enabled",
        "Filter": {"Prefix": prefix},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": destination,
    }


def _put_with_role_retry(ctx, s3, bucket, config):
    """PutBucketReplication, retried only while the new role is not yet visible to S3."""
    for attempt in range(8):
        try:
            return s3.put_bucket_replication(Bucket=bucket, ReplicationConfiguration=config)
        except ClientError as exc:
            left = ctx.time_left()
            if (exc.response["Error"]["Code"] != "InvalidRequest" or "role" not in
                    exc.response["Error"].get("Message", "").lower() or attempt == 7
                    or (left is not None and left < 60)):
                raise
            time.sleep(min(2 ** attempt, 15))


def _rules(s3, bucket):
    return {r["ID"]: r for r in s3.get_bucket_replication(Bucket=bucket)
            ["ReplicationConfiguration"]["Rules"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """S3 Replication Time Control accepts only 15 minutes as its Time value: a rule asking for 30
    is refused and leaves the live replication configuration as it was, while 15 is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-rtc-src-")
    destination = ctx.unique_name("sim2real-rtc-dst-")
    # The role outlives both buckets: the source's replication configuration names it.
    role = _replication_role(ctx, iam, source, destination)
    _versioned_bucket(ctx, s3, source)
    _versioned_bucket(ctx, s3, destination)
    dest_arn = f"arn:aws:s3:::{destination}"

    plain = _rule("plain", 1, "p/", dest_arn)
    _put_with_role_retry(ctx, s3, source, {"Role": role, "Rules": [plain]})
    assert set(_rules(s3, source)) == {"plain"}, "the base rule did not read back"

    refused = {"Role": role, "Rules": [plain, _rule("timed", 2, "rt/", dest_arn, rtc_minutes=30)]}
    got = _refusal(lambda: s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=refused))
    assert got == ("InvalidArgument", "Invalid time minute value"), (
        f"a ReplicationTime of 30 minutes answered {got!r}"
    )

    after_refusal = _rules(s3, source)
    assert set(after_refusal) == {"plain"}, (
        f"the refused configuration changed the live rules to {sorted(after_refusal)!r}"
    )
    assert "ReplicationTime" not in after_refusal["plain"]["Destination"], (
        f"the live rule gained ReplicationTime: {after_refusal['plain']['Destination']!r}"
    )

    accepted = {"Role": role, "Rules": [plain, _rule("timed", 2, "rt/", dest_arn, rtc_minutes=15)]}
    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=accepted)
    live = _rules(s3, source)
    assert set(live) == {"plain", "timed"}, f"after the 15-minute rule the rules are {sorted(live)!r}"
    timed = live["timed"]["Destination"]
    assert timed.get("ReplicationTime") == {"Status": "Enabled", "Time": {"Minutes": 15}}, (
        f"the accepted rule reads back ReplicationTime {timed.get('ReplicationTime')!r}"
    )
    assert timed.get("Metrics") == {"Status": "Enabled", "EventThreshold": {"Minutes": 15}}, (
        f"the accepted rule reads back Metrics {timed.get('Metrics')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
