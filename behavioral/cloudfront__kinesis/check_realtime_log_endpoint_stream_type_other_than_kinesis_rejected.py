"""realtime-log-endpoint-stream-type-other-than-kinesis-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "realtime-log-endpoint-stream-type-other-than-kinesis-rejected"
GROUP = "validation"
SERVICES = ["cloudfront", "kinesis"]

_TAG = {"Key": "sim2real", "Value": "rtl-stream-type"}
_LOG_FIELDS = ["timestamp", "sc-status"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """Return ``(code, message)`` of the refusal ``call`` raises; raise if it succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_stream_active(kinesis, name, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream {name} still {summary['StreamStatus']!r} after {budget_s}s"
            )
        time.sleep(2)


def _delete_role(iam, role, policy):
    iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _endpoint(stream_type, role_arn, stream_arn):
    return [{
        "StreamType": stream_type,
        "KinesisStreamConfig": {"RoleARN": role_arn, "StreamARN": stream_arn},
    }]


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "plane:control",
    "cap:c1",
)
def run(ctx) -> None:
    """A real-time log endpoint is refused unless its StreamType is Kinesis.

    The same stream and role under StreamType Kinesis are accepted and stored as sent.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/real-time-logs.html
    """
    cf = ctx.client("cloudfront")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-rtlst-")
    kinesis.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                          Tags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    stream_arn = _wait_stream_active(kinesis, stream, 240)["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-rtlst-")
    policy = "realtime-log-delivery"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "cloudfront.amazonaws.com"},
                           "Action": "sts:AssumeRole",
                           "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
        }),
        Tags=[_TAG],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role, policy), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["kinesis:DescribeStreamSummary", "kinesis:DescribeStream",
                                  "kinesis:PutRecord", "kinesis:PutRecords"],
                       "Resource": stream_arn}],
    }))

    # Refused first, so a wrongly accepted config is created and torn down under its own name.
    # The lowercase spelling shows the match is on the exact value, not a case-folded one.
    for stream_type in ("Firehose", "kinesis"):
        refused_name = ctx.unique_name("sim2real-xsvc-rtlst-bad-")
        ctx.on_cleanup(_teardown(lambda n=refused_name: cf.delete_realtime_log_config(Name=n),
                                 "NoSuchRealtimeLogConfig"))
        got = _refusal(lambda n=refused_name, t=stream_type: cf.create_realtime_log_config(
            Name=n, SamplingRate=100, Fields=_LOG_FIELDS,
            EndPoints=_endpoint(t, role_arn, stream_arn)))
        want = ("InvalidArgument",
                f"The parameter EndPoint {stream_type} is not a supported stream type.")
        assert got == want, (
            f"StreamType {stream_type} must be refused as {want!r}, got {got!r}"
        )
        missing = _refusal(lambda n=refused_name: cf.get_realtime_log_config(Name=n))
        assert missing == ("NoSuchRealtimeLogConfig",
                           "The specified real-time log configuration does not exist."), (
            f"a refused create must leave no config behind; GetRealtimeLogConfig answered "
            f"{missing!r}"
        )

    kept_name = ctx.unique_name("sim2real-xsvc-rtlst-ok-")
    created = cf.create_realtime_log_config(
        Name=kept_name, SamplingRate=100, Fields=_LOG_FIELDS,
        EndPoints=_endpoint("Kinesis", role_arn, stream_arn))["RealtimeLogConfig"]
    ctx.on_cleanup(_teardown(lambda: cf.delete_realtime_log_config(Name=kept_name),
                             "NoSuchRealtimeLogConfig"))
    read = cf.get_realtime_log_config(Name=kept_name)["RealtimeLogConfig"]
    assert read["ARN"] == created["ARN"], (
        f"the config read by name must be the one created: {read['ARN']!r} != {created['ARN']!r}"
    )
    endpoints = read["EndPoints"]
    assert len(endpoints) == 1 and endpoints[0]["StreamType"] == "Kinesis", (
        f"the accepted endpoint must be stored with StreamType Kinesis, got {endpoints!r}"
    )
    stored = endpoints[0]["KinesisStreamConfig"]
    assert (stored["StreamARN"], stored["RoleARN"]) == (stream_arn, role_arn), (
        f"the stored endpoint must name the stream and role sent; stream matched "
        f"{stored['StreamARN'] == stream_arn}, role matched {stored['RoleARN'] == role_arn}"
    )
    described = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert described["StreamARN"] == stored["StreamARN"], (
        "the stored StreamARN must resolve to the stream Kinesis describes by name"
    )

    cf.delete_realtime_log_config(Name=kept_name)
    gone = _refusal(lambda: cf.get_realtime_log_config(Name=kept_name))
    assert gone == ("NoSuchRealtimeLogConfig",
                    "The specified real-time log configuration does not exist."), (
        f"a deleted config must read as NoSuchRealtimeLogConfig, got {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
