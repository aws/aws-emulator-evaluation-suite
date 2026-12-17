"""firehose-event-destination-role-without-stream-access-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firehose-event-destination-role-without-stream-access-rejected"
GROUP = "wiring"
SERVICES = ["firehose", "iam", "ses"]

_TAG = [{"Key": "sim2real", "Value": "ses-firehose-destination"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _trust(service: str, condition: dict | None = None) -> str:
    stmt = {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _delete_stream(firehose, name: str) -> None:
    """Delete the stream and wait until it is gone, so its role and bucket outlive it."""
    firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 45
    while True:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"delivery stream {name!r} still present 45 s after its delete")
        time.sleep(2)


def _stream(ctx, s3, iam, firehose) -> str:
    """A DirectPut stream into the check's own bucket; returns its ARN once ACTIVE."""
    bucket = ctx.unique_name("sim2real-xsvc-fh-").lower()
    kwargs = {}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))

    writer = ctx.unique_name("sim2real-xsvc-fh-")
    writer_arn = iam.create_role(
        RoleName=writer, AssumeRolePolicyDocument=_trust("firehose.amazonaws.com"), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, writer), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=writer,
        PolicyName="write-own-bucket",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket"],
                        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                    }
                ],
            }
        ),
    )

    name = ctx.unique_name("sim2real-xsvc-fh-")
    ctx.on_cleanup(_teardown(lambda: _delete_stream(firehose, name), "ResourceNotFoundException"))
    config = {"RoleARN": writer_arn, "BucketARN": f"arn:aws:s3:::{bucket}"}
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=name,
                DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=config,
                Tags=_TAG,
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Firehose yet.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 60.0)))
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE" or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert desc["DeliveryStreamStatus"] == "ACTIVE", (
        f"delivery stream status {desc['DeliveryStreamStatus']!r}, expected 'ACTIVE'"
    )
    arn = desc["DeliveryStreamARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:firehose:{re.escape(ctx.region)}:{ctx.account}:deliverystream/{re.escape(name)}",
        arn,
    ), f"delivery stream ARN has an unexpected form: {arn!r}"
    return arn


def _destinations(ses, config_set: str) -> dict:
    got = ses.describe_configuration_set(
        ConfigurationSetName=config_set, ConfigurationSetAttributeNames=["eventDestinations"]
    )
    return {d["Name"]: d for d in got.get("EventDestinations", [])}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SES refuses a Firehose event destination whose role it can assume but which may not write
    to the stream, keeps no destination, and accepts the identical request once the role may.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-firehose.html
    """
    ses = ctx.client("ses")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    firehose = ctx.client("firehose")

    stream_arn = _stream(ctx, s3, iam, firehose)

    config_set = ctx.unique_name("sim2real-xsvc-cs-")
    role = ctx.unique_name("sim2real-xsvc-ses-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_trust(
            "ses.amazonaws.com", {"StringEquals": {"AWS:SourceAccount": ctx.account}}
        ),
        Tags=_TAG,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"role ARN has an unexpected form: {role_arn!r}"
    )

    ses.create_configuration_set(ConfigurationSet={"Name": config_set})
    ctx.on_cleanup(
        _teardown(
            lambda: ses.delete_configuration_set(ConfigurationSetName=config_set),
            "ConfigurationSetDoesNotExist",
        )
    )

    destination = {
        "Name": "to-firehose",
        "Enabled": True,
        "MatchingEventTypes": ["send", "delivery"],
        "KinesisFirehoseDestination": {"IAMRoleARN": role_arn, "DeliveryStreamARN": stream_arn},
    }

    def attach():
        return ses.create_configuration_set_event_destination(
            ConfigurationSetName=config_set, EventDestination=destination
        )

    cannot_assume = ("InvalidFirehoseDestination", f"Could not assume IAM role <{role_arn}>.")
    cannot_access = (
        "InvalidFirehoseDestination",
        f"Could not access Kinesis Firehose Stream <{stream_arn}> using IAM role <{role_arn}>",
    )
    # The trust policy of a new role becomes usable by SES only after IAM propagates it.
    for attempt in range(10):
        got = _refusal(attach)
        if got != cannot_assume:
            break
        time.sleep(min(2 ** attempt, 10))
    assert got == cannot_access, (
        f"a role SES may assume but which has no Firehose permission must be refused with "
        f"{cannot_access!r}; got {got!r}"
    )
    assert "to-firehose" not in _destinations(ses, config_set), (
        "the refused destination must not be stored on the configuration set"
    )

    iam.put_role_policy(
        RoleName=role,
        PolicyName="put-to-stream",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["firehose:PutRecord", "firehose:PutRecordBatch"],
                        "Resource": stream_arn,
                    }
                ],
            }
        ),
    )
    # The granted permission becomes effective only after IAM propagates it.
    accepted = False
    last = None
    for attempt in range(10):
        try:
            attach()
            accepted = True
            break
        except ClientError as exc:
            last = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if last != cannot_access:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert accepted, f"the identical request was still refused after the grant: {last!r}"

    stored = None
    for _ in range(15):
        stored = _destinations(ses, config_set).get("to-firehose")
        if stored:
            break
        time.sleep(2)
    assert stored is not None, "the accepted destination is missing from the configuration set"
    assert stored["KinesisFirehoseDestination"] == destination["KinesisFirehoseDestination"], (
        f"stored Firehose destination {stored['KinesisFirehoseDestination']!r} differs from the "
        f"accepted one"
    )
    assert sorted(stored["MatchingEventTypes"]) == ["delivery", "send"], (
        f"stored event types {stored['MatchingEventTypes']!r}, expected delivery and send"
    )
    assert stored["Enabled"] is True, f"stored Enabled {stored['Enabled']!r}, expected True"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
