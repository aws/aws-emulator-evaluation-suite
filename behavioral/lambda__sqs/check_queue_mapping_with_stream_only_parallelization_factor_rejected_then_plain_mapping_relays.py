"""queue-mapping-with-stream-only-parallelization-factor-rejected-then-plain-mapping-relays."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-mapping-with-stream-only-parallelization-factor-rejected-then-plain-mapping-relays"
GROUP = "event-source-mapping-validation"
SERVICES = ["lambda", "sqs"]

_FORWARDER = """\
import os
import boto3

_out = boto3.client("sqs")


def handler(event, context):
    for rec in event["Records"]:
        _out.send_message(QueueUrl=os.environ["SINK_URL"], MessageBody=rec["body"])
    return {"forwarded": len(event["Records"])}
"""
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` reads in a row miss it; raise if it keeps coming back."""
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
                raise AssertionError(f"log group {name!r} still reappearing after {budget_s}s")
            time.sleep(interval_s)


def _bound(ctx, cap: float) -> float:
    """A wait of at most ``cap`` seconds that leaves the teardown room in the check's budget."""
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 120.0))


def _remove_mapping(lam, uuid: str, budget_s: float = 20.0) -> None:
    """Delete a mapping once it is out of a transition, then wait until Lambda no longer knows it."""
    deadline = time.monotonic() + budget_s
    deleted = False
    while time.monotonic() < deadline:
        try:
            state = lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and state in ("Enabled", "Disabled"):
            lam.delete_event_source_mapping(UUID=uuid)
            deleted = True
        time.sleep(2)
    raise AssertionError(f"mapping {uuid!r} still present {budget_s:.0f}s after its delete began")


def _settle(ctx, lam, uuid: str, cap: float) -> str:
    """The mapping's state once it leaves Creating, or the last state read when the bound ends."""
    deadline = time.monotonic() + _bound(ctx, cap)
    state = lam.get_event_source_mapping(UUID=uuid)["State"]
    while state == "Creating" and time.monotonic() < deadline:
        time.sleep(2)
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
    return state


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _await_body(sqs, url: str, body: str, budget_s: float) -> list[str]:
    """Bodies read from ``url`` until ``body`` is among them or the budget runs out."""
    seen: list[str] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            seen.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if body in seen:
            return seen
    return seen


def _create_mapping_once_role_settles(lam, **kwargs) -> dict:
    """Create a mapping, waiting out a new role whose queue permissions have not propagated."""
    for attempt in range(8):
        try:
            return lam.create_event_source_mapping(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or "execution role" not in msg or attempt == 7):
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A queue mapping that sets the stream-only ParallelizationFactor is refused and nothing
    polls the queue; the same mapping without it is accepted and relays the queue's messages.
    """
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    tag = {"sim2real": CHECK}

    sink_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-sink-"), tags=tag)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=sink_url), *_QUEUE_GONE))
    warm_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-warm-"), tags=tag)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=warm_url), *_QUEUE_GONE))
    src_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-src-"), tags=tag)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=src_url), *_QUEUE_GONE))
    arn = {
        u: sqs.get_queue_attributes(QueueUrl=u, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        for u in (sink_url, warm_url, src_url)
    }

    role = ctx.unique_name("sim2real-xsvc-fwd-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="queues", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
             "Resource": [arn[warm_url], arn[src_url]]},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": arn[sink_url]},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="queues"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-fwd-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _FORWARDER)
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10,
                Environment={"Variables": {"SINK_URL": sink_url}}, Tags=tag,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # A mapping on a separate queue first, so the role is usable before the refused call.
    warm = _create_mapping_once_role_settles(
        lam, EventSourceArn=arn[warm_url], FunctionName=fn, BatchSize=1)
    ctx.on_cleanup(lambda u=warm["UUID"]: _remove_mapping(lam, u))
    warm_state = _settle(ctx, lam, warm["UUID"], 120)
    assert warm_state == "Enabled", f"the first queue mapping settled in {warm_state!r}"

    code, msg = _refusal(lambda: lam.create_event_source_mapping(
        EventSourceArn=arn[src_url], FunctionName=fn, BatchSize=1, ParallelizationFactor=2))
    assert code == "InvalidParameterValueException", (
        f"a queue mapping with ParallelizationFactor=2 was refused with {code!r}: {msg!r}")
    assert msg == "Unsupported ParallelizationFactor parameter for given event source mapping type.", (
        f"refusal message was {msg!r}")

    listed = [
        m["UUID"]
        for page in lam.get_paginator("list_event_source_mappings").paginate(
            EventSourceArn=arn[src_url], FunctionName=fn)
        for m in page["EventSourceMappings"]
    ]
    assert listed == [], f"the refused create still left mapping(s) on the queue: {listed!r}"

    left_body = ctx.unique_name("unpolled-")
    sqs.send_message(QueueUrl=src_url, MessageBody=left_body)
    back = _await_body(sqs, src_url, left_body, _bound(ctx, 30))
    assert back == [left_body], (
        f"with no mapping the queue should hand its message straight back, read {back!r}")

    plain = lam.create_event_source_mapping(EventSourceArn=arn[src_url], FunctionName=fn, BatchSize=1)
    ctx.on_cleanup(lambda u=plain["UUID"]: _remove_mapping(lam, u))
    assert plain["EventSourceArn"] == arn[src_url], (
        f"the plain mapping names source {plain['EventSourceArn']!r}")
    assert "ParallelizationFactor" not in plain, (
        f"a queue mapping reported ParallelizationFactor={plain.get('ParallelizationFactor')!r}")

    state = _settle(ctx, lam, plain["UUID"], 120)
    assert state == "Enabled", f"the plain mapping settled in {state!r}, not 'Enabled'"

    relayed_body = ctx.unique_name("relayed-")
    sqs.send_message(QueueUrl=src_url, MessageBody=relayed_body)
    seen = _await_body(sqs, sink_url, relayed_body, _bound(ctx, 180))
    assert relayed_body in seen, (
        f"the plain mapping did not relay the message to the sink; the sink held {seen!r}")
    assert left_body not in seen, (
        f"the message read back and deleted before the mapping existed was relayed: {seen!r}")

    # The mappings go here, inside the check's budget, so the teardown only backstops them.
    for uuid in (plain["UUID"], warm["UUID"]):
        _remove_mapping(lam, uuid, _bound(ctx, 120))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
