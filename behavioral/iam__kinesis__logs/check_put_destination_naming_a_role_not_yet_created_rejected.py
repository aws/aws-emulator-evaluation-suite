"""put-destination-naming-a-role-not-yet-created-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-destination-naming-a-role-not-yet-created-rejected"
GROUP = "logs"
SERVICES = ["iam", "kinesis", "logs"]


def _teardown(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _do


def _refused(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _delivery_role(ctx, iam, name: str, stream_arn: str) -> None:
    """A role CloudWatch Logs may assume to PutRecord on the one stream, removed at the end."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="put-record", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-record"), "NoSuchEntity"))


def _put_once_role_usable(logs, **kwargs) -> dict:
    """PutDestination, retried a bounded number of times while a fresh role propagates."""
    for attempt in range(10):
        try:
            return logs.put_destination(**kwargs)["destination"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _listed(logs, name: str) -> list:
    pages = logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=name)
    return [d for page in pages for d in page["destinations"] if d["destinationName"] == name]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutDestination to an ACTIVE Kinesis stream is refused while its role does not exist yet and
    no destination is created; once that role exists the identical call succeeds, as it does for a
    twin destination whose role was created first.
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-dst-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    desc = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert desc["StreamStatus"] == "ACTIVE", f"stream status was {desc['StreamStatus']!r}"
    stream_arn = desc["StreamARN"]
    kinesis.add_tags_to_stream(StreamName=stream, Tags={"sim2real": CHECK})

    early_role = ctx.unique_name("sim2real-xsvc-dst-a-")
    _delivery_role(ctx, iam, early_role, stream_arn)
    late_role = ctx.unique_name("sim2real-xsvc-dst-b-")
    late_arn = f"arn:aws:iam::{ctx.account}:role/{late_role}"

    control = ctx.unique_name("sim2real-xsvc-dst-ok-")
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=control),
                             "ResourceNotFoundException"))
    made = _put_once_role_usable(
        logs, destinationName=control, targetArn=stream_arn,
        roleArn=f"arn:aws:iam::{ctx.account}:role/{early_role}")
    assert made["targetArn"] == stream_arn, f"control destination targets {made['targetArn']!r}"
    assert [d["destinationName"] for d in _listed(logs, control)] == [control], (
        "the control destination is not listed"
    )

    dest = ctx.unique_name("sim2real-xsvc-dst-late-")
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=dest),
                             "ResourceNotFoundException"))
    put = {"destinationName": dest, "targetArn": stream_arn, "roleArn": late_arn}
    got = _refused(lambda: logs.put_destination(**put))
    assert got == (
        "InvalidParameterException",
        "Could not deliver test message to specified destination. Check if the destination is "
        "valid.",
    ), (
        f"PutDestination naming a missing role gave {got!r}"
    )
    assert _listed(logs, dest) == [], "a destination was created despite the refusal"

    _delivery_role(ctx, iam, late_role, stream_arn)
    made = _put_once_role_usable(logs, **put)
    assert (made["destinationName"], made["targetArn"], made["roleArn"]) == (
        dest, stream_arn, late_arn), f"PutDestination after the role exists returned {made!r}"
    listed = _listed(logs, dest)
    assert [(d["targetArn"], d["roleArn"]) for d in listed] == [(stream_arn, late_arn)], (
        f"DescribeDestinations after the role exists listed {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
