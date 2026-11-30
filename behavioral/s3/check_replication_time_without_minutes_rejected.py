"""replication-time-without-minutes-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-time-without-minutes-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_EMPTY_TIME_MSG = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _ignore(*codes: str):
    """Run ``undo`` as a cleanup that returns only on the resource's not-found codes."""

    def wrap(undo):
        def run_undo() -> None:
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in codes:
                    raise

        return run_undo

    return wrap


def _make_bucket(ctx, s3, name: str) -> None:
    args: dict = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)


def _drop_bucket(s3, name: str) -> None:
    """Remove every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
        ]
        if doomed:
            errors = s3.delete_objects(Bucket=name, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise AssertionError(f"{len(errors)} version(s) were not deleted: {errors[:3]!r}")
    s3.delete_bucket(Bucket=name)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _replication_rules(s3, bucket: str) -> list:
    try:
        return s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationConfigurationNotFoundError":
            return []
        raise


def _rule(dst_arn: str, rule_id: str, time_value: dict) -> dict:
    return {
        "ID": rule_id,
        "Priority": 1,
        "Status": "Enabled",
        "Filter": {"Prefix": "rtc/"},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {
            "Bucket": dst_arn,
            "ReplicationTime": {"Status": "Enabled", "Time": time_value},
            "Metrics": {"Status": "Enabled", "EventThreshold": {"Minutes": 15}},
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A replication rule whose S3 RTC Time container carries no Minutes is refused as MalformedXML
    and leaves the stored rule set as it was; the same rule with 15 minutes is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-time-control.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    src = ctx.unique_name("sim2real-rtcmin-src-")
    dst = ctx.unique_name("sim2real-rtcmin-dst-")
    role = ctx.unique_name("sim2real-rtcmin-role-")
    src_arn, dst_arn = f"arn:aws:s3:::{src}", f"arn:aws:s3:::{dst}"

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore("NoSuchEntity")(lambda: _drop_role(iam, role)))
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": src_arn},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"{src_arn}/*"},
            {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateDelete",
                                           "s3:ReplicateTags"],
             "Resource": f"{dst_arn}/*"},
        ],
    }))

    for name in (dst, src):
        _make_bucket(ctx, s3, name)
        ctx.on_cleanup(_ignore("NoSuchBucket")(lambda n=name: _drop_bucket(s3, n)))
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})

    good = _rule(dst_arn, "rtc-fifteen", {"Minutes": 15})
    deadline = time.monotonic() + max(30.0, min(90.0, ctx.time_left() - 60.0))
    for attempt in range(10):
        try:
            s3.put_bucket_replication(
                Bucket=src, ReplicationConfiguration={"Role": role_arn, "Rules": [good]},
            )
            break
        except ClientError as exc:
            # A role IAM has just created can be unknown to S3 for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidArgument" or time.monotonic() > deadline \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))

    stored = _replication_rules(s3, src)
    assert [r.get("ID") for r in stored] == ["rtc-fifteen"], f"stored rules {stored!r}"
    rtc = stored[0]["Destination"].get("ReplicationTime")
    assert rtc == {"Status": "Enabled", "Time": {"Minutes": 15}}, f"stored ReplicationTime {rtc!r}"

    bad = _rule(dst_arn, "rtc-empty", {})
    code, message = _refusal(lambda: s3.put_bucket_replication(
        Bucket=src, ReplicationConfiguration={"Role": role_arn, "Rules": [bad]},
    ))
    assert code == "MalformedXML", f"an RTC Time with no Minutes was refused with {code!r}"
    assert message == _EMPTY_TIME_MSG, f"the refusal said {message!r}"

    after = _replication_rules(s3, src)
    assert [r.get("ID") for r in after] == ["rtc-fifteen"], (
        f"the refused rule set changed the stored rules to {after!r}"
    )
    assert after[0]["Destination"].get("ReplicationTime") == rtc, (
        f"the refused rule set changed ReplicationTime to {after[0]['Destination']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
