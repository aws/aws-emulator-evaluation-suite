"""sqs-loop-stopped-by-recursion-guard-moves-message-to-source-dead-letter-queue."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-loop-stopped-by-recursion-guard-moves-message-to-source-dead-letter-queue"
GROUP = "recursion"
SERVICES = ["lambda", "sqs"]

# Each function stops writing the event back at this depth, so an unguarded loop ends here.
_CEILING = 21

_HANDLER = """\
import json
import os

import boto3

_SQS = boto3.client("sqs")


def handler(event, context):
    for record in event["Records"]:
        body = json.loads(record["body"])
        depth = int(body["depth"])
        if depth < int(body["ceiling"]):
            _SQS.send_message(QueueUrl=os.environ["LOOP_URL"],
                              MessageBody=json.dumps(dict(body, depth=depth + 1)))
        _SQS.send_message(QueueUrl=os.environ["TRACE_URL"], MessageBody=json.dumps(
            {"fn": context.function_name, "run": body["run"], "depth": depth}))
"""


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
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s:.0f}s")
            time.sleep(interval_s)


_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")




def _queue(ctx, sqs, name: str, attributes: dict | None = None) -> tuple[str, str]:
    """Create a standard queue; return its URL and ARN."""
    attrs = {"VisibilityTimeout": "60", **(attributes or {})}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[a-z-]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
                        arn), f"queue ARN of an unexpected form: {arn!r}"
    return url, arn


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("loop.py", _HANDLER)
    return buf.getvalue()


def _drop_function(lam, name: str) -> None:
    """Delete the function and wait until GetFunction no longer finds it."""
    lam.delete_function(FunctionName=name)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} was still readable 120 s after its delete")


def _function(ctx, lam, logs, name: str, role_arn: str, env: dict) -> str:
    """Create one queue-looping function, retrying only while its new role is not assumable."""
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    code = _package()
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="loop.handler",
                Code={"ZipFile": code}, Timeout=20, MemorySize=256,
                Environment={"Variables": env}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err["Message"] or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda n=name: _drop_function(lam, n), "ResourceNotFoundException"))
    arn = made["FunctionArn"]
    assert re.fullmatch(
        rf"arn:[a-z-]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}", arn
    ), f"CreateFunction returned FunctionArn of an unexpected form: {arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return arn


def _drop_mapping(lam, uuid_: str) -> None:
    """Delete the mapping and wait until GetEventSourceMapping no longer finds it."""
    lam.delete_event_source_mapping(UUID=uuid_)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid_)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"event source mapping {uuid_} was still readable 180 s after its delete")


def _mapping(ctx, lam, name: str, queue_arn: str) -> None:
    """Map the queue to the function one message at a time; wait until the mapping is Enabled."""
    for attempt in range(10):
        try:
            made = lam.create_event_source_mapping(
                FunctionName=name, EventSourceArn=queue_arn, BatchSize=1, Enabled=True)
            break
        except ClientError as exc:
            # A new role grant answers this refusal until it reaches Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    mapping = made["UUID"]
    ctx.on_cleanup(_teardown(lambda u=mapping: _drop_mapping(lam, u), "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-f-]{36}", mapping), f"the mapping UUID has an unexpected form: {mapping!r}"
    deadline = time.monotonic() + 180
    state = made.get("State")
    while state != "Enabled":
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping {mapping} still {state!r} after 180 s")
        time.sleep(2)
        state = lam.get_event_source_mapping(UUID=mapping)["State"]


def _set_loop(lam, name: str, value: str) -> None:
    lam.put_function_recursion_config(FunctionName=name, RecursiveLoop=value)
    read = lam.get_function_recursion_config(FunctionName=name).get("RecursiveLoop")
    assert read == value, f"GetFunctionRecursionConfig on {name} read {read!r}, set {value!r}"


def _drain(sqs, url: str) -> list[dict]:
    """One long-poll receive; each message read is deleted and returned as its parsed body, with
    its string message attributes under ``_attrs``."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                              MessageAttributeNames=["All"])
    out = []
    for m in got.get("Messages", []):
        body = json.loads(m["Body"])
        body["_attrs"] = {k: v.get("StringValue")
                          for k, v in (m.get("MessageAttributes") or {}).items()}
        out.append(body)
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _collect(ctx, sqs, url: str, keep, done, budget_s: float, what: str) -> list[dict]:
    """Receive from ``url`` until ``done(kept)`` holds; raise naming ``what`` past the budget."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(budget_s, left - 120))
    kept: list[dict] = []
    while True:
        kept.extend(m for m in _drain(sqs, url) if keep(m))
        if done(kept):
            return kept
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never arrived; received {kept!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function writing each message back to the queue that triggers it is stopped after about
    the documented 16 invocations and that message moves to the queue's dead-letter queue; an
    Allow twin loops on.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    guarded = ctx.unique_name("sim2real-xsvc-rqg-")
    twin = ctx.unique_name("sim2real-xsvc-rqt-")
    role = ctx.unique_name("sim2real-xsvc-rqr-")

    trace_url, trace_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-rq-trace-"))
    dlq_url, dlq_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-rq-dlq-"))
    redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "1"})
    guarded_url, guarded_q = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-rqg-src-"),
                                    {"RedrivePolicy": redrive})
    twin_url, twin_q = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-rqt-src-"))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": [guarded_q, twin_q],
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                    "sqs:SendMessage"]},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": trace_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="loop-and-report",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="loop-and-report"),
        "NoSuchEntity"))

    _function(ctx, lam, logs, guarded, role_arn, {"LOOP_URL": guarded_url, "TRACE_URL": trace_url})
    _function(ctx, lam, logs, twin, role_arn, {"LOOP_URL": twin_url, "TRACE_URL": trace_url})
    _set_loop(lam, guarded, "Terminate")
    _set_loop(lam, twin, "Allow")
    _mapping(ctx, lam, guarded, guarded_q)
    _mapping(ctx, lam, twin, twin_q)

    # The Allow twin proves the loop runs end to end and that its ceiling is reachable; a hop a
    # propagating grant refuses is redelivered by its queue after the visibility timeout.
    twin_run = str(uuid.uuid4())
    sqs.send_message(QueueUrl=twin_url,
                     MessageBody=json.dumps({"depth": 1, "ceiling": _CEILING, "run": twin_run}))
    want = set(range(1, _CEILING + 1))
    seen = _collect(ctx, sqs, trace_url, lambda m: m.get("run") == twin_run,
                    lambda kept: {m["depth"] for m in kept} >= want, 420,
                    f"every depth 1..{_CEILING} of the Allow twin")
    assert {m["depth"] for m in seen} >= want, f"the twin reached {sorted({m['depth'] for m in seen})!r}"

    run_id = str(uuid.uuid4())
    sqs.send_message(QueueUrl=guarded_url,
                     MessageBody=json.dumps({"depth": 1, "ceiling": _CEILING, "run": run_id}))
    letters = _collect(ctx, sqs, dlq_url, lambda m: m.get("run") == run_id, bool, 420,
                       "the stopped message in the source queue's dead-letter queue")
    letter = dict(letters[0])
    letter.pop("_attrs")
    stopped_at = letter.get("depth")
    assert isinstance(stopped_at, int) and 15 <= stopped_at <= 19, (
        f"the dead-lettered message carried depth {stopped_at!r}, not the one after about the "
        f"documented 16 invocations (15..19): {letter!r}")
    assert letter == {"depth": stopped_at, "ceiling": _CEILING, "run": run_id}, (
        f"the dead-lettered message is not the stopped event: {letter!r}")

    hops = _collect(ctx, sqs, trace_url, lambda m: m.get("run") == run_id,
                    lambda kept: {m["depth"] for m in kept} >= set(range(1, stopped_at)), 120,
                    f"every depth below the stopped one ({stopped_at})")
    depths = {m["depth"] for m in hops}
    assert depths == set(range(1, stopped_at)), (
        f"the guarded loop ran depths {sorted(depths)!r}; the message at depth {stopped_at} must "
        f"never have been processed")
    # The approximate counts converge, so the empty source queue is polled for.
    counts = ("ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible")
    deadline = time.monotonic() + 90
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=guarded_url, AttributeNames=list(counts))["Attributes"]
        if all(attrs.get(k) == "0" for k in counts):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the stopped message stayed in the source queue: {attrs!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
