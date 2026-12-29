"""replication-rtc-empty-duration-containers-rejected-as-malformed."""
from __future__ import annotations

import copy
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-rtc-empty-duration-containers-rejected-as-malformed"
GROUP = "replication-time-control"
SERVICES = ["s3"]

_FIFTEEN = 15
_MALFORMED = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(fn) -> tuple[str, str]:
    """The error ``fn`` is refused with; an accepted call raises instead of returning."""
    try:
        reply = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"S3 accepted a request it should refuse: {reply!r}")


def _replication_role(ctx, iam, role: str, names: dict) -> str:
    """An S3-trusted role scoped by an inline policy to replicating names['src'] into names['dst']."""
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "s3.amazonaws.com"}}]}
    created = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                              Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{names['src']}",
         "Action": ["s3:ListBucket", "s3:GetReplicationConfiguration"]},
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{names['src']}/*",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl"]},
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{names['dst']}/*",
         "Action": ["s3:ReplicateObject", "s3:ReplicateDelete"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="rtc-replication",
                        PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="rtc-replication"),
        "NoSuchEntity"))
    return created["Role"]["Arn"]


def _legal_rule(role_arn: str, destination: str) -> dict:
    """A replication configuration with RTC and metrics both set to the only accepted 15 minutes."""
    return {"Role": role_arn, "Rules": [{
        "ID": "timed", "Status": "Enabled", "Priority": 3, "Filter": {"Prefix": "timed/"},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {
            "Bucket": f"arn:aws:s3:::{destination}",
            "ReplicationTime": {"Status": "Enabled", "Time": {"Minutes": _FIFTEEN}},
            "Metrics": {"Status": "Enabled", "EventThreshold": {"Minutes": _FIFTEEN}},
        },
    }]}


def _emptied(config: dict, block: str, container: str) -> dict:
    """``config`` with Destination[block][container] sent as an empty element."""
    broken = copy.deepcopy(config)
    broken["Rules"][0]["Destination"][block][container] = {}
    return broken


def _stored_rules(ctx, s3, bucket: str) -> list:
    """The bucket's replication rules, read until an accepted configuration is visible."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        try:
            return s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ReplicationConfigurationNotFoundError":
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the accepted replication configuration never read back")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutBucketReplication refuses an S3 RTC Time or metrics EventThreshold sent as an empty element
    as malformed XML, though Minutes is optional in the model; the stored rule is left unchanged.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ReplicationTimeValue.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    names = {"src": ctx.unique_name("sim2real-rtce-a-").lower(),
             "dst": ctx.unique_name("sim2real-rtce-b-").lower()}
    role_arn = _replication_role(ctx, iam, ctx.unique_name("sim2real-rtce-"), names)
    for name in (names["dst"], names["src"]):
        kwargs = {"Bucket": name}
        if ctx.region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**kwargs)
        ctx.on_cleanup(_teardown(lambda n=name: s3.delete_bucket(Bucket=n), "NoSuchBucket"))
        s3.put_bucket_tagging(Bucket=name,
                              Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    legal = _legal_rule(role_arn, names["dst"])

    no_time = _code_and_message(lambda: s3.put_bucket_replication(
        Bucket=names["src"], ReplicationConfiguration=_emptied(legal, "ReplicationTime", "Time")))
    assert no_time == _MALFORMED, f"an empty ReplicationTime Time element answered {no_time!r}"
    nothing = _code_and_message(lambda: s3.get_bucket_replication(Bucket=names["src"]))
    assert nothing == (
        "ReplicationConfigurationNotFoundError", "The replication configuration was not found"
    ), (
        f"after the refused put the bucket's replication read answered {nothing!r}"
    )

    s3.put_bucket_replication(Bucket=names["src"], ReplicationConfiguration=legal)
    before = {"Rules": _stored_rules(ctx, s3, names["src"])}
    dest = before["Rules"][0]["Destination"]
    assert (dest.get("ReplicationTime"), dest.get("Metrics")) == (
        {"Status": "Enabled", "Time": {"Minutes": _FIFTEEN}},
        {"Status": "Enabled", "EventThreshold": {"Minutes": _FIFTEEN}},
    ), f"the accepted rule's destination reads back as {dest!r}"

    no_threshold = _code_and_message(lambda: s3.put_bucket_replication(
        Bucket=names["src"],
        ReplicationConfiguration=_emptied(legal, "Metrics", "EventThreshold")))
    assert no_threshold == _MALFORMED, (
        f"an empty Metrics EventThreshold element answered {no_threshold!r}"
    )
    after = s3.get_bucket_replication(Bucket=names["src"])["ReplicationConfiguration"]
    assert after["Rules"] == before["Rules"], (
        f"the refused put changed the stored rules from {before['Rules']!r} to {after['Rules']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
