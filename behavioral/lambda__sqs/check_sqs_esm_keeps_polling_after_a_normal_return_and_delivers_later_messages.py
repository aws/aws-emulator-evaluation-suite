"""sqs-esm-keeps-polling-after-a-normal-return-and-delivers-later-messages."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-keeps-polling-after-a-normal-return-and-delivers-later-messages"
GROUP = "event-source-mapping"
SERVICES = ["lambda", "sqs"]

_ROUNDS = 3

# Returns a plain value with no failure report: Lambda reads that as a fully processed batch.
_SOURCE = """
import json
import os

import boto3

_out = boto3.client("sqs")


def handler(event, context):
    for rec in event["Records"]:
        _out.send_message(
            QueueUrl=os.environ["OBSERVED_URL"],
            MessageBody=json.dumps({"id": rec["messageId"], "body": rec["body"],
                                    "request": context.aws_request_id}),
        )
    return {"processed": len(event["Records"])}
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
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _execution_role(ctx, iam, source_arn: str, observed_arn: str) -> str:
    """A role Lambda assumes: poll the source queue and write to the observation queue only."""
    name = ctx.unique_name("sim2real-xsvc-kprole-")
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
    name = ctx.unique_name("sim2real-xsvc-kpfn-")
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



def _next_observation(sqs, url: str, budget_s: float = 180.0) -> dict:
    """The next record the function forwarded, deleted from the observation queue once read."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            return json.loads(msg["Body"])
    raise AssertionError(f"the function forwarded nothing within {budget_s}s")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A handler that returns normally leaves the mapping reading: each message sent only after
    the previous one was handled reaches the function in its own invocation, and the queue drains.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs.html
    """
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    # A long visibility timeout: a batch Lambda failed to delete could not come back in time.
    src_url, src_arn = _queue(ctx, sqs, "kpsrc", {"VisibilityTimeout": "900"})
    obs_url, obs_arn = _queue(ctx, sqs, "kpobs", {})
    role_arn = _execution_role(ctx, ctx.client("iam"), src_arn, obs_arn)
    fn = _function(ctx, lam, ctx.client("logs"), role_arn, obs_url)
    _mapping(ctx, lam, fn, src_arn, 1)

    requests = []
    for i in range(_ROUNDS):
        body = f"sim2real-round-{i}"
        msg_id = sqs.send_message(QueueUrl=src_url, MessageBody=body)["MessageId"]
        rec = _next_observation(sqs, obs_url)
        assert (rec["id"], rec["body"]) == (msg_id, body), (
            f"round {i}: the function was handed {rec['id']!r}/{rec['body']!r}, "
            f"expected the message just sent ({body!r})")
        requests.append(rec["request"])

    assert len(set(requests)) == _ROUNDS, (
        f"{_ROUNDS} messages sent one after another should take {_ROUNDS} invocations; "
        f"distinct request ids seen: {len(set(requests))}")

    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + 120
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=src_url, AttributeNames=names)["Attributes"]
        counts = {k: int(attrs[k]) for k in names}
        if counts == {k: 0 for k in names}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"handled messages stayed on the source queue: {counts!r}")
        time.sleep(3)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
