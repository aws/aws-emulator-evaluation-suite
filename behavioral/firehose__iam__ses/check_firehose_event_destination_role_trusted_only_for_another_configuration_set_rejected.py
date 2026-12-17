"""firehose-event-destination-role-trusted-only-for-another-configuration-set-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firehose-event-destination-role-trusted-only-for-another-configuration-set-rejected"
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
    """SES assumes a Firehose destination role only for the configuration set its trust policy
    names in aws:SourceArn: another set's identical destination is refused until the trust adds it.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-firehose.html
    """
    ses = ctx.client("ses")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    firehose = ctx.client("firehose")

    stream_arn = _stream(ctx, s3, iam, firehose)
    partition = stream_arn.split(":", 2)[1]

    trusted_set = ctx.unique_name("sim2real-xsvc-cs-")
    other_set = ctx.unique_name("sim2real-xsvc-cs-")
    for config_set in (trusted_set, other_set):
        ses.create_configuration_set(ConfigurationSet={"Name": config_set})
        ctx.on_cleanup(
            _teardown(
                lambda cs=config_set: ses.delete_configuration_set(ConfigurationSetName=cs),
                "ConfigurationSetDoesNotExist",
            )
        )

    def set_arn(name: str) -> str:
        return f"arn:{partition}:ses:{ctx.region}:{ctx.account}:configuration-set/{name}"

    def scoped(*names: str) -> str:
        return _trust(
            "ses.amazonaws.com",
            {
                "StringEquals": {
                    "AWS:SourceAccount": ctx.account,
                    "AWS:SourceArn": [set_arn(n) for n in names],
                }
            },
        )

    role = ctx.unique_name("sim2real-xsvc-ses-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=scoped(trusted_set), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"role ARN has an unexpected form: {role_arn!r}"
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

    destination = {
        "Name": "to-firehose",
        "Enabled": True,
        "MatchingEventTypes": ["bounce"],
        "KinesisFirehoseDestination": {"IAMRoleARN": role_arn, "DeliveryStreamARN": stream_arn},
    }
    cannot_assume = ("InvalidFirehoseDestination", f"Could not assume IAM role <{role_arn}>.")

    def attach_until_accepted(config_set: str) -> None:
        """Attach the destination, waiting out IAM propagation of the role and its trust."""
        last = None
        for attempt in range(10):
            try:
                ses.create_configuration_set_event_destination(
                    ConfigurationSetName=config_set, EventDestination=destination
                )
                return
            except ClientError as exc:
                last = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
                if last[0] != "InvalidFirehoseDestination":
                    raise
                time.sleep(min(2 ** attempt, 10))
        raise AssertionError(f"{config_set!r} never accepted the destination: {last!r}")

    attach_until_accepted(trusted_set)

    got = _refusal(
        lambda: ses.create_configuration_set_event_destination(
            ConfigurationSetName=other_set, EventDestination=destination
        )
    )
    assert got == cannot_assume, (
        f"a set the role's aws:SourceArn does not name must be refused with {cannot_assume!r}; "
        f"got {got!r}"
    )
    assert "to-firehose" not in _destinations(ses, other_set), (
        "the refused destination must not be stored on the untrusted configuration set"
    )

    iam.update_assume_role_policy(RoleName=role, PolicyDocument=scoped(trusted_set, other_set))
    attach_until_accepted(other_set)

    for config_set in (trusted_set, other_set):
        stored = None
        for _ in range(15):
            stored = _destinations(ses, config_set).get("to-firehose")
            if stored:
                break
            time.sleep(2)
        assert stored is not None, f"the accepted destination is missing from {config_set!r}"
        assert stored["KinesisFirehoseDestination"] == destination["KinesisFirehoseDestination"], (
            f"{config_set!r} stores Firehose destination {stored['KinesisFirehoseDestination']!r}, "
            f"not the accepted one"
        )
        assert stored["MatchingEventTypes"] == ["bounce"], (
            f"{config_set!r} stores event types {stored['MatchingEventTypes']!r}, expected ['bounce']"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
