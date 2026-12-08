"""esm-empty-on-failure-destination-removes-the-destination."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "esm-empty-on-failure-destination-removes-the-destination"
GROUP = "event-source-mapping"
SERVICES = ["lambda"]

_SOURCE = """\
def handler(event, context):
    return {"records": len(event.get("Records", []))}
"""


def _zip(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", source)
    return out.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(probe, done, what: str, budget_s: float = 180.0):
    """Repeat ``probe()`` until ``done(result)``; raises with the last result at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s}s; last {last!r}")
        time.sleep(2)


def _stream(ctx, kinesis) -> str:
    """A one-shard stream of the check's own, ACTIVE; its ARN."""
    name = ctx.unique_name("sim2real-esmdest-")
    kinesis.create_stream(StreamName=name, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    summary = _wait(lambda: kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
                    lambda s: s["StreamStatus"] != "CREATING", f"stream {name} leaving CREATING")
    assert summary["StreamStatus"] == "ACTIVE", f"stream {name} reached {summary['StreamStatus']!r}"
    return summary["StreamARN"]


def _queue(ctx, sqs) -> str:
    """A queue of the check's own for failed-batch records; its ARN."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-esmdest-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _execution_role(ctx, iam, stream_arn: str, queue_arn: str) -> str:
    """A role that reads this stream and sends to this queue, and nothing else."""
    name = ctx.unique_name("sim2real-esmdest-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                    "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards",
                    "kinesis:SubscribeToShard"],
         "Resource": stream_arn},
        {"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="stream-and-queue",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-and-queue"),
        "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, fn: str, role_arn: str) -> None:
    """CreateFunction, waiting out only the fresh role not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip(_SOURCE)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    cfg = _wait(lambda: lam.get_function_configuration(FunctionName=fn),
                lambda c: c["State"] != "Pending", f"function {fn} leaving Pending", 120.0)
    assert cfg["State"] == "Active", f"function {fn} reached State={cfg['State']!r}"


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until a read misses it, so the role and stream outlive it."""
    _teardown(lambda: lam.delete_event_source_mapping(UUID=uuid), "ResourceNotFoundException")()
    deadline = time.monotonic() + 240
    while True:
        try:
            state = lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event source mapping still {state!r} after 240s")
        time.sleep(2)


def _settled(lam, uuid: str) -> dict:
    """The mapping once it is out of Creating and Updating."""
    return _wait(lambda: lam.get_event_source_mapping(UUID=uuid),
                 lambda m: m["State"] not in ("Creating", "Updating"),
                 "the event source mapping settling")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateEventSourceMapping with an empty OnFailure Destination removes the mapping's on-failure
    destination and leaves its retry settings as they were; a later update can set it again.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/kinesis-on-failure-destination.html
    """
    lam = ctx.client("lambda")
    stream_arn = _stream(ctx, ctx.client("kinesis"))
    queue_arn = _queue(ctx, ctx.client("sqs"))
    role_arn = _execution_role(ctx, ctx.client("iam"), stream_arn, queue_arn)
    fn = ctx.unique_name("sim2real-esmdest-fn-")
    _create_function(ctx, lam, fn, role_arn)

    for attempt in range(10):
        try:
            made = lam.create_event_source_mapping(
                EventSourceArn=stream_arn, FunctionName=fn, StartingPosition="LATEST",
                Enabled=False, BatchSize=7, MaximumRetryAttempts=2,
                BisectBatchOnFunctionError=True,
                DestinationConfig={"OnFailure": {"Destination": queue_arn}})
            break
        except ClientError as exc:
            # The fresh role's stream and queue permissions are refused until IAM propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    uuid = made["UUID"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", uuid), (
        f"CreateEventSourceMapping must mint an 8-4-4-4-12 hex UUID, got {len(uuid)} chars")
    ctx.on_cleanup(lambda: _delete_mapping(lam, uuid))

    mapping = _settled(lam, uuid)
    assert mapping["State"] == "Disabled", f"the disabled mapping settled as {mapping['State']!r}"
    assert mapping["DestinationConfig"]["OnFailure"].get("Destination") == queue_arn, (
        f"the on-failure destination must read back as the queue, got "
        f"{mapping['DestinationConfig']!r}")

    lam.update_event_source_mapping(UUID=uuid, DestinationConfig={"OnFailure": {"Destination": ""}})
    mapping = _settled(lam, uuid)
    assert mapping["State"] == "Disabled", f"the mapping settled as {mapping['State']!r}"
    assert mapping.get("DestinationConfig") == {"OnFailure": {}}, (
        f"an empty Destination must remove the on-failure destination, the mapping reads "
        f"{mapping.get('DestinationConfig')!r}")
    kept = {k: mapping.get(k) for k in ("BatchSize", "MaximumRetryAttempts",
                                         "BisectBatchOnFunctionError", "EventSourceArn")}
    assert kept == {"BatchSize": 7, "MaximumRetryAttempts": 2, "BisectBatchOnFunctionError": True,
                    "EventSourceArn": stream_arn}, (
        f"removing the destination must leave the other settings as they were, got {kept!r}")

    listed = [m for page in lam.get_paginator("list_event_source_mappings").paginate(
        FunctionName=fn) for m in page["EventSourceMappings"] if m["UUID"] == uuid]
    assert len(listed) == 1, f"the mapping must be listed once for its function, got {len(listed)}"
    assert listed[0].get("DestinationConfig") == {"OnFailure": {}}, (
        f"the listing must agree that no destination remains, got "
        f"{listed[0].get('DestinationConfig')!r}")

    lam.update_event_source_mapping(UUID=uuid,
                                    DestinationConfig={"OnFailure": {"Destination": queue_arn}})
    mapping = _settled(lam, uuid)
    assert mapping["DestinationConfig"]["OnFailure"].get("Destination") == queue_arn, (
        f"setting the destination again must read back the queue, got "
        f"{mapping['DestinationConfig']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
