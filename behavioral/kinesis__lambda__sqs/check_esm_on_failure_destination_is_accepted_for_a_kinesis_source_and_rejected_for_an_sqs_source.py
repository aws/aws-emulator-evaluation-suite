"""esm-on-failure-destination-is-accepted-for-a-kinesis-source-and-rejected-for-an-sqs-source."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "esm-on-failure-destination-is-accepted-for-a-kinesis-source-and-rejected-for-an-sqs-source"
GROUP = "event-source-mapping"
SERVICES = ["kinesis", "lambda", "sqs"]

_HANDLER = 'def handler(event, context):\n    return {"seen": len(event.get("Records", []))}\n'
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An OnFailure queue destination is kept on a Kinesis mapping but refused on an SQS-queue
    mapping of the same function and role, which leaves no mapping; the identical SQS create
    without the destination is accepted.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventsourcemapping.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")

    stream = _new_stream(ctx, kin, "sim2real-xsvc-dstsrc-")
    source_q = _new_queue(ctx, sqs, "sim2real-xsvc-dstin-")
    dead_q = _new_queue(ctx, sqs, "sim2real-xsvc-dstfail-")
    role = _new_role(ctx, iam, [
        {"Effect": "Allow", "Resource": stream["arn"],
         "Action": ["kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:DescribeStream",
                    "kinesis:DescribeStreamSummary", "kinesis:ListShards"]},
        {"Effect": "Allow", "Resource": "*", "Action": ["kinesis:ListStreams"]},
        {"Effect": "Allow", "Resource": source_q["arn"],
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
        {"Effect": "Allow", "Resource": dead_q["arn"], "Action": ["sqs:SendMessage"]},
        {"Effect": "Allow", "Resource": "*",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
    ])
    fn = _new_function(ctx, lam, logs, role)
    on_failure = {"OnFailure": {"Destination": dead_q["arn"]}}

    kinesis_esm = _new_mapping(ctx, lam, EventSourceArn=stream["arn"], FunctionName=fn,
                               StartingPosition="TRIM_HORIZON", Enabled=False,
                               DestinationConfig=on_failure)
    assert _settle(lam, kinesis_esm) == "Disabled", "the Kinesis mapping did not settle Disabled"
    kept = lam.get_event_source_mapping(UUID=kinesis_esm).get("DestinationConfig", {})
    assert kept.get("OnFailure", {}).get("Destination") == dead_q["arn"], (
        f"the Kinesis mapping reads back DestinationConfig {kept!r}, expected the OnFailure queue"
    )

    queue_mapping = dict(EventSourceArn=source_q["arn"], FunctionName=fn, BatchSize=10, Enabled=False)
    got = _refusal(ctx, lam, dict(queue_mapping, DestinationConfig=on_failure))
    expected = ("InvalidParameterValueException",
                "Unsupported DestinationConfig parameter for given event source mapping type.")
    assert got == expected, f"an SQS mapping with an OnFailure destination returned {got!r}, expected {expected!r}"
    assert _sources(lam, fn) == [stream["arn"]], (
        f"after the refusal the function maps {_sources(lam, fn)!r}, expected only the stream"
    )

    queue_esm = _new_mapping(ctx, lam, **queue_mapping)
    assert _settle(lam, queue_esm) == "Disabled", "the SQS mapping without a destination did not settle Disabled"
    assert sorted(_sources(lam, fn)) == sorted([stream["arn"], source_q["arn"]]), (
        f"the function maps {_sources(lam, fn)!r}, expected the stream and the source queue"
    )


def _refusal(ctx, lam, kwargs: dict) -> tuple:
    """``(code, message)`` of a refused create; an accepted one is cleaned up and fails the check."""
    try:
        made = lam.create_event_source_mapping(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda u=made["UUID"]: _drop_mapping(lam, u))
    raise AssertionError(f"the SQS mapping was accepted with an OnFailure destination: {made!r}")


def _sources(lam, fn: str) -> list:
    pages = lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn)
    return [m["EventSourceArn"] for p in pages for m in p["EventSourceMappings"]]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_stream(ctx, kin, prefix: str) -> dict:
    name = ctx.unique_name(prefix)
    kin.create_stream(StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=name), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    return {"name": name, "arn": arn}


def _new_queue(ctx, sqs, prefix: str) -> dict:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}


def _new_role(ctx, iam, statements: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-dstrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="sources",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="sources"),
                             "NoSuchEntity"))
    return arn


def _new_function(ctx, lam, logs, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-dstfn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="app.handler", Code={"ZipFile": buf.getvalue()},
                                Timeout=10, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role created moments ago is not assumable until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return name


def _new_mapping(ctx, lam, **kwargs) -> str:
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(**kwargs)["UUID"]
            break
        except ClientError as exc:
            # The role's source grant may not have propagated to the validating read yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda u=uuid: _drop_mapping(lam, u))
    return uuid


def _settle(lam, uuid: str, budget_s: float = 120.0) -> str:
    """The mapping's state once it leaves the transitional Creating/Disabling/Updating states."""
    deadline = time.monotonic() + budget_s
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state in ("Enabled", "Disabled"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping still {state!r} after {budget_s}s")
        time.sleep(2)


def _drop_mapping(lam, uuid: str) -> None:
    _teardown(lambda: lam.delete_event_source_mapping(UUID=uuid), "ResourceNotFoundException")()
    for _ in range(20):
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("event source mapping still present 40 s after its delete")


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
