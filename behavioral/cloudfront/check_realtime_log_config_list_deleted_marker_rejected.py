"""realtime-log-config-list-deleted-marker-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "realtime-log-config-list-deleted-marker-rejected"
GROUP = "pagination"
SERVICES = ["cloudfront"]

_MARKER_MESSAGE = "The request contains an invalid real-time log marker."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message, http_status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _active_stream_arn(ctx, kinesis, name: str) -> str:
    """Poll the stream until ACTIVE and return its ARN."""
    left = ctx.time_left()
    budget = max(30.0, (left if left is not None else 240.0) - 90.0)
    deadline = time.monotonic() + budget
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"stream {name!r} was still {summary['StreamStatus']!r} after {budget:.0f}s"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRealtimeLogConfigs continues after a live configuration's name as Marker, but refuses
    the name of a configuration just deleted with 400 InvalidArgument, not NoSuchRealtimeLogConfig."""
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    cf = ctx.client("cloudfront")
    base = ctx.unique_name("sim2real-behav-rtmark-")
    role_name = f"{base}-role"
    stream_name = f"{base}-stream"
    kept, dropped = f"{base}-a-kept", f"{base}-b-dropped"

    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "cloudfront.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::\d{{12}}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    kinesis.create_stream(
        StreamName=stream_name, ShardCount=1, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream_name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _active_stream_arn(ctx, kinesis, stream_name)
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesis:[a-z0-9-]+:\d{{12}}:stream/{re.escape(stream_name)}", stream_arn
    ), f"DescribeStreamSummary returned an ARN of unexpected shape: {stream_arn!r}"

    writer = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "kinesis:DescribeStreamSummary",
                    "kinesis:DescribeStream",
                    "kinesis:PutRecord",
                    "kinesis:PutRecords",
                ],
                "Resource": stream_arn,
            }
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="stream-writer", PolicyDocument=json.dumps(writer)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="stream-writer"),
            "NoSuchEntity",
        )
    )

    endpoints = [
        {"StreamType": "Kinesis", "KinesisStreamConfig": {"RoleARN": role_arn, "StreamARN": stream_arn}}
    ]
    for name in (kept, dropped):
        made = cf.create_realtime_log_config(
            EndPoints=endpoints, Fields=["timestamp"], Name=name, SamplingRate=1
        )["RealtimeLogConfig"]
        ctx.on_cleanup(
            _teardown(
                lambda n=name: cf.delete_realtime_log_config(Name=n), "NoSuchRealtimeLogConfig"
            )
        )
        assert made["ARN"].endswith(f":realtime-log-config/{name}"), (
            f"CreateRealtimeLogConfig returned ARN {made['ARN']!r} for {name!r}"
        )

    # Positive control: a live configuration's name continues the listing with the next name,
    # which is the other own configuration because both share a unique prefix.
    after_kept = cf.list_realtime_log_configs(MaxItems="1", Marker=kept)["RealtimeLogConfigs"]
    assert after_kept.get("Marker") == kept, (
        f"listing echoed Marker {after_kept.get('Marker')!r}, expected the live name {kept!r}"
    )
    following = [item["Name"] for item in after_kept.get("Items") or []]
    assert following == [dropped], (
        f"listing after {kept!r} with MaxItems=1 gave {following!r}, expected [{dropped!r}]"
    )

    cf.delete_realtime_log_config(Name=dropped)
    code, message, status = _refusal(lambda: cf.get_realtime_log_config(Name=dropped))
    assert (code, status) == ("NoSuchRealtimeLogConfig", 404), (
        f"reading the deleted configuration gave {code!r} {status!r}, expected 404 NoSuchRealtimeLogConfig"
    )
    assert message == "The specified real-time log configuration does not exist.", (
        f"reading the deleted configuration gave message {message!r}"
    )

    code, message, status = _refusal(
        lambda: cf.list_realtime_log_configs(MaxItems="1", Marker=dropped)
    )
    assert code == "InvalidArgument", (
        f"a Marker naming the deleted configuration gave {code!r}, expected InvalidArgument"
    )
    assert status == 400, f"a Marker naming the deleted configuration gave HTTP {status!r}"
    assert message == _MARKER_MESSAGE, (
        f"a Marker naming the deleted configuration gave message {message!r}"
    )

    # The refusal is about the dead marker only: the live one still pages.
    again = cf.list_realtime_log_configs(MaxItems="1", Marker=kept)["RealtimeLogConfigs"]
    assert again.get("Marker") == kept, (
        f"after the refusal, listing echoed Marker {again.get('Marker')!r}, expected {kept!r}"
    )
    still = [item["Name"] for item in again.get("Items") or []]
    assert dropped not in still, f"the deleted configuration was still listed: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
