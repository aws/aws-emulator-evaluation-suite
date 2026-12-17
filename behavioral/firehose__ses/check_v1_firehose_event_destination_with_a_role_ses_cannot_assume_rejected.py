"""v1-firehose-event-destination-with-a-role-ses-cannot-assume-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "v1-firehose-event-destination-with-a-role-ses-cannot-assume-rejected"
GROUP = "event-publishing"
SERVICES = ["firehose", "ses"]

_TAG = [{"Key": "sim2real", "Value": "v1-firehose-untrusted-role"}]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _role(iam, name, principal, statement, cleanups):
    """A role trusting ``principal`` with one inline policy; its delete is registered at once."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]

    def drop(n=name):
        for policy in iam.list_role_policies(RoleName=n)["PolicyNames"]:
            iam.delete_role_policy(RoleName=n, PolicyName=policy)
        iam.delete_role(RoleName=n)

    cleanups(_teardown(drop, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    return arn


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _create_stream(fh, name, role_arn, bucket_arn, deadline):
    """Create a DirectPut stream to S3, retrying while its new role is not yet assumable."""
    for attempt in range(10):
        try:
            return fh.create_delivery_stream(
                DeliveryStreamName=name,
                DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={"RoleARN": role_arn, "BucketARN": bucket_arn},
                Tags=_TAG,
            )["DeliveryStreamARN"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the delivery stream was never accepted while its role propagated")


def _wait_stream(fh, name, deadline):
    while True:
        status = fh.describe_delivery_stream(DeliveryStreamName=name)[
            "DeliveryStreamDescription"
        ]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return
        assert status == "CREATING", f"delivery stream {name!r} reached {status!r}, not ACTIVE"
        assert time.monotonic() < deadline, f"delivery stream {name!r} still {status!r}"
        time.sleep(2)


def _delete_stream(fh, name):
    fh.delete_delivery_stream(DeliveryStreamName=name)
    deadline = time.monotonic() + 120
    while True:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"delivery stream {name!r} still listed 120 s after its delete")
        time.sleep(2)


def _destinations(ses, config_set):
    described = ses.describe_configuration_set(
        ConfigurationSetName=config_set, ConfigurationSetAttributeNames=["eventDestinations"]
    )
    return {d["Name"]: d for d in described.get("EventDestinations", [])}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SES refuses a Firehose event destination whose role does not trust ses.amazonaws.com
    (InvalidFirehoseDestination) and attaches nothing; once the trust names SES the same call succeeds.
    """
    ses = ctx.client("ses")
    fh = ctx.client("firehose")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(30.0, min(300.0, left - 90.0)))

    bucket = ctx.unique_name("sim2real-xsvc-fhtr-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    bucket_arn = f"arn:{ses.meta.partition}:s3:::{bucket}"

    stream = ctx.unique_name("sim2real-xsvc-fhtr-")
    stream_arn = f"arn:{ses.meta.partition}:firehose:{ctx.region}:{ctx.account}:deliverystream/{stream}"
    publish = {
        "Effect": "Allow",
        "Action": ["firehose:PutRecord", "firehose:PutRecordBatch"],
        "Resource": stream_arn,
    }
    # The role under test trusts only Firehose; it is created first so it has propagated
    # by the time the trusted twin is first accepted.
    untrusted_arn = _role(
        iam, ctx.unique_name("sim2real-xsvc-sesu-"), "firehose.amazonaws.com", publish, ctx.on_cleanup
    )
    writer_arn = _role(
        iam,
        ctx.unique_name("sim2real-xsvc-fhw-"),
        "firehose.amazonaws.com",
        {
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket"],
            "Resource": [bucket_arn, f"{bucket_arn}/*"],
        },
        ctx.on_cleanup,
    )
    trusted_arn = _role(
        iam, ctx.unique_name("sim2real-xsvc-sest-"), "ses.amazonaws.com", publish, ctx.on_cleanup
    )

    created_arn = _create_stream(fh, stream, writer_arn, bucket_arn, deadline)
    ctx.on_cleanup(_teardown(lambda n=stream: _delete_stream(fh, n), "ResourceNotFoundException"))
    assert created_arn == stream_arn, f"the stream was created as {created_arn!r}, not {stream_arn!r}"
    _wait_stream(fh, stream, deadline)

    config_set = ctx.unique_name("sim2real-xsvc-cfg-")
    ses.create_configuration_set(ConfigurationSet={"Name": config_set})
    ctx.on_cleanup(
        _teardown(
            lambda n=config_set: ses.delete_configuration_set(ConfigurationSetName=n),
            "ConfigurationSetDoesNotExist",
        )
    )

    def destination(role_arn):
        return {
            "Name": ctx.unique_name("sim2real-xsvc-dest-"),
            "Enabled": True,
            "MatchingEventTypes": ["send", "reject"],
            "KinesisFirehoseDestination": {"IAMRoleARN": role_arn, "DeliveryStreamARN": stream_arn},
        }

    def attach_when_assumable(dest):
        """Create ``dest``, waiting out IAM propagation of a role SES is allowed to assume."""
        waiting = f"Could not assume IAM role <{dest['KinesisFirehoseDestination']['IAMRoleARN']}>."
        for attempt in range(10):
            try:
                ses.create_configuration_set_event_destination(
                    ConfigurationSetName=config_set, EventDestination=dest
                )
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] != "InvalidFirehoseDestination" or err.get("Message") != waiting:
                    raise
                assert time.monotonic() < deadline, f"SES still answers {err!r} for a role trusting it"
                time.sleep(min(2 ** attempt, 15))
                continue
            ctx.on_cleanup(
                _teardown(
                    lambda n=config_set, d=dest["Name"]: ses.delete_configuration_set_event_destination(
                        ConfigurationSetName=n, EventDestinationName=d
                    ),
                    "ConfigurationSetDoesNotExist",
                    "EventDestinationDoesNotExist",
                )
            )
            return
        raise AssertionError(f"SES never accepted a role trusting it: {dest['Name']!r}")

    control = destination(trusted_arn)
    attach_when_assumable(control)
    attached = _destinations(ses, config_set)
    assert control["Name"] in attached, (
        f"the destination whose role trusts SES is not attached: {sorted(attached)!r}"
    )

    refused = destination(untrusted_arn)
    code, message = _refusal(
        lambda: ses.create_configuration_set_event_destination(
            ConfigurationSetName=config_set, EventDestination=refused
        )
    )
    assert (code, message) == (
        "InvalidFirehoseDestination",
        f"Could not assume IAM role <{untrusted_arn}>.",
    ), f"a role trusting only Firehose was refused as {code!r}: {message!r}"
    attached = _destinations(ses, config_set)
    assert refused["Name"] not in attached and control["Name"] in attached, (
        f"after the refusal the configuration set holds {sorted(attached)!r}"
    )

    iam.update_assume_role_policy(
        RoleName=untrusted_arn.rsplit("/", 1)[1],
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ses.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )
    attach_when_assumable(refused)
    attached = _destinations(ses, config_set)
    assert set(attached) >= {control["Name"], refused["Name"]}, (
        f"once its role trusts SES the destination is not attached: {sorted(attached)!r}"
    )
    read = attached[refused["Name"]]
    assert read["KinesisFirehoseDestination"] == refused["KinesisFirehoseDestination"], (
        f"the restored destination reads back as {read!r}"
    )
    assert sorted(read["MatchingEventTypes"]) == ["reject", "send"] and read["Enabled"] is True, (
        f"the restored destination reads back its events and state as {read!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
