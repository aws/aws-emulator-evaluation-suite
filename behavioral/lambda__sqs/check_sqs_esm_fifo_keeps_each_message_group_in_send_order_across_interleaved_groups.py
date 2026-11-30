"""sqs-esm-fifo-keeps-each-message-group-in-send-order-across-interleaved-groups."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-fifo-keeps-each-message-group-in-send-order-across-interleaved-groups"
GROUP = "event-source-mapping"
SERVICES = ["lambda", "sqs"]

_GROUPS = ["sim2real-g-alpha", "sim2real-g-beta", "sim2real-g-gamma"]
_PER_GROUP = 4

# Forwards each record, in the order the batch lists them, to a FIFO queue keyed by its group.
_SOURCE = """
import json
import os

import boto3

_out = boto3.client("sqs")


def handler(event, context):
    for rec in event["Records"]:
        group = rec["attributes"]["MessageGroupId"]
        _out.send_message(
            QueueUrl=os.environ["OBSERVED_URL"],
            MessageBody=json.dumps({"group": group, "body": rec["body"]}),
            MessageGroupId=group,
            MessageDeduplicationId=rec["messageId"],
        )
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 3.0,
                    budget_s: float = 40.0) -> None:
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _queue(ctx, sqs, label: str, attributes: dict) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-") + ".fifo"
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _execution_role(ctx, iam, source_arn: str, observed_arn: str) -> str:
    """A role Lambda assumes: poll the source queue and write to the observation queue only."""
    name = ctx.unique_name("sim2real-xsvc-fgrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                    "sqs:ChangeMessageVisibility"]},
        {"Effect": "Allow", "Resource": observed_arn, "Action": "sqs:SendMessage"}]}
    iam.put_role_policy(RoleName=name, PolicyName="queue-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-access"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role_arn: str, observed_url: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-fgfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30,
                Environment={"Variables": {"OBSERVED_URL": observed_url}},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing to poll but the create.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until a read no longer finds it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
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
            raise AssertionError(f"mapping {uuid} still readable 120s after its delete")
        time.sleep(3)


def _mapping(ctx, lam, fn: str, source_arn: str, batch_size: int) -> str:
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                FunctionName=fn, EventSourceArn=source_arn, BatchSize=batch_size)["UUID"]
            break
        except ClientError as exc:
            # The execution role's queue permissions may not have propagated yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda u=uuid: _delete_mapping(lam, u))
    deadline = time.monotonic() + 180
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            return uuid
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping never reached Enabled; last state {state!r}")
        time.sleep(3)



def _per_group(sqs, url: str, want: int, budget_s: float = 240.0) -> dict:
    """group -> bodies in the order the observation queue serves them, until ``want`` arrive."""
    order: dict = {}
    total = 0
    deadline = time.monotonic() + budget_s
    while total < want:
        if time.monotonic() > deadline:
            raise AssertionError(f"only {total} of {want} records reached the function: {order!r}")
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            rec = json.loads(msg["Body"])
            order.setdefault(rec["group"], []).append(rec["body"])
            total += 1
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return order


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """On a FIFO queue with several message groups sent interleaved, the function sees every
    group's messages exactly in that group's send order, whatever the order between groups.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs.html
    """
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    fifo = {"FifoQueue": "true", "ContentBasedDeduplication": "false"}
    src_url, src_arn = _queue(ctx, sqs, "fgsrc", {**fifo, "VisibilityTimeout": "120"})
    obs_url, obs_arn = _queue(ctx, sqs, "fgobs", fifo)
    role_arn = _execution_role(ctx, ctx.client("iam"), src_arn, obs_arn)
    fn = _function(ctx, lam, ctx.client("logs"), role_arn, obs_url)
    _mapping(ctx, lam, fn, src_arn, 10)

    expected = {g: [f"{g}-step-{i}" for i in range(_PER_GROUP)] for g in _GROUPS}
    for i in range(_PER_GROUP):
        for g in _GROUPS:
            sqs.send_message(QueueUrl=src_url, MessageBody=expected[g][i], MessageGroupId=g,
                             MessageDeduplicationId=f"{g}-{i}")

    order = _per_group(sqs, obs_url, len(_GROUPS) * _PER_GROUP)
    assert sorted(order) == sorted(_GROUPS), (
        f"records arrived for groups {sorted(order)!r}, expected {sorted(_GROUPS)!r}")
    for g in _GROUPS:
        assert order[g] == expected[g], (
            f"group {g!r} reached the function as {order[g]!r}, expected {expected[g]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
