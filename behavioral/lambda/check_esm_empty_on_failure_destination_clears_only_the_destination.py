"""esm-empty-on-failure-destination-clears-only-the-destination."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "esm-empty-on-failure-destination-clears-only-the-destination"
GROUP = "event-source-mapping"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'records': len(event.get('Records', []))}\n"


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _poll(read, done, what: str, budget_s: float = 120.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _delete_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so its role and stream outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 120
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("event source mapping still present 120 s after its delete")
        time.sleep(2)


def _retry_role(call):
    """Run ``call`` while a freshly written role or policy is not yet visible (at most 10 tries)."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            last = exc
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the execution role never took effect: {last.response['Error']!r}")


def _on_failure(mapping: dict) -> dict:
    return (mapping.get("DestinationConfig") or {}).get("OnFailure") or {}


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateEventSourceMapping with an empty OnFailure Destination removes the stream mapping's
    on-failure destination and keeps its retry settings; setting the queue again restores it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/kafka-on-failure.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-esmdest-")

    role = f"{base}-role"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    table = f"{base}-tbl"
    created = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_table(ddb, table), "ResourceNotFoundException"))
    stream_arn = created["TableDescription"]["LatestStreamArn"]
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    queue_url = sqs.create_queue(QueueName=f"{base}-dlq", tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords",
                                       "dynamodb:GetShardIterator", "dynamodb:ListStreams"],
         "Resource": stream_arn},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="stream-and-queue", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="stream-and-queue"),
                             "NoSuchEntity"))

    fn = f"{base}-fn"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _retry_role(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": buf.getvalue()}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _poll(lambda: lam.get_function_configuration(FunctionName=fn)["State"],
          lambda s: s in ("Active", "Failed"), "the function becoming Active")

    # Disabled, so the mapping never polls the stream or invokes the function.
    mapping = _retry_role(lambda: lam.create_event_source_mapping(
        EventSourceArn=stream_arn, FunctionName=fn, StartingPosition="LATEST", Enabled=False,
        MaximumRetryAttempts=2, MaximumRecordAgeInSeconds=3600,
        DestinationConfig={"OnFailure": {"Destination": queue_arn}}, Tags={"sim2real": CHECK}))
    uuid = mapping["UUID"]
    ctx.on_cleanup(lambda: _delete_mapping(lam, uuid))

    settled = _poll(lambda: lam.get_event_source_mapping(UUID=uuid), lambda m: m["State"] == "Disabled",
                    "the new mapping settling Disabled")
    assert _on_failure(settled).get("Destination") == queue_arn, (
        f"the mapping must start with the queue as its on-failure destination, got "
        f"{_on_failure(settled)!r}"
    )

    lam.update_event_source_mapping(UUID=uuid, DestinationConfig={"OnFailure": {"Destination": ""}})
    cleared = _poll(lambda: lam.get_event_source_mapping(UUID=uuid),
                    lambda m: m["State"] == "Disabled" and not _on_failure(m).get("Destination"),
                    "the mapping settling Disabled without an on-failure destination")
    assert not _on_failure(cleared).get("Destination"), (
        f"an empty Destination must remove the on-failure destination, it reads "
        f"{_on_failure(cleared)!r}"
    )
    assert (cleared["MaximumRetryAttempts"], cleared["MaximumRecordAgeInSeconds"]) == (2, 3600), (
        f"clearing the destination must keep the retry settings (2, 3600), got "
        f"({cleared.get('MaximumRetryAttempts')!r}, {cleared.get('MaximumRecordAgeInSeconds')!r})"
    )
    listed = [m for page in lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn)
              for m in page["EventSourceMappings"]]
    assert [m["UUID"] for m in listed] == [uuid], f"the function lists {len(listed)} mappings, expected 1"
    assert not _on_failure(listed[0]).get("Destination"), (
        f"ListEventSourceMappings must agree the destination is gone, it reads {_on_failure(listed[0])!r}"
    )

    lam.update_event_source_mapping(UUID=uuid, DestinationConfig={"OnFailure": {"Destination": queue_arn}})
    restored = _poll(lambda: lam.get_event_source_mapping(UUID=uuid),
                     lambda m: m["State"] == "Disabled" and _on_failure(m).get("Destination") == queue_arn,
                     "the mapping settling Disabled with the queue restored as its on-failure destination")
    assert _on_failure(restored).get("Destination") == queue_arn, (
        f"setting the queue again must restore the destination, it reads {_on_failure(restored)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
