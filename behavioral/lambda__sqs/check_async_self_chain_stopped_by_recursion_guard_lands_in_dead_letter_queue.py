"""async-self-chain-stopped-by-recursion-guard-lands-in-dead-letter-queue."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "async-self-chain-stopped-by-recursion-guard-lands-in-dead-letter-queue"
GROUP = "recursion"
SERVICES = ["lambda", "sqs"]

# Each function stops handing the event on at this depth, so an unguarded chain ends here.
_CEILING = 21

_HANDLER = """\
import json
import os

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

_LAMBDA = boto3.client("lambda", config=Config(retries={"max_attempts": 0}))
_SQS = boto3.client("sqs")


def handler(event, context):
    depth = int(event["depth"])
    note = {"fn": context.function_name, "run": event["run"], "depth": depth}
    if depth < int(event["ceiling"]):
        nxt = dict(event, depth=depth + 1)
        try:
            _LAMBDA.invoke(FunctionName=context.function_name, InvocationType="Event",
                           Payload=json.dumps(nxt).encode())
        except ClientError as exc:
            note["refused"] = [exc.response["Error"].get("Code"),
                               exc.response["Error"].get("Message")]
    _SQS.send_message(QueueUrl=os.environ["TRACE_URL"], MessageBody=json.dumps(note))
    return note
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


def _queue(ctx, sqs, name: str) -> tuple[str, str]:
    """Create a standard queue; return its URL and ARN."""
    url = sqs.create_queue(QueueName=name, Attributes={"VisibilityTimeout": "120"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[a-z-]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
                        arn), f"queue ARN of an unexpected form: {arn!r}"
    return url, arn


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hop.py", _HANDLER)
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


def _function(ctx, lam, logs, name: str, role_arn: str, trace_url: str,
              dead_letter: str | None) -> str:
    """Create one self-forwarding function, retrying only while its new role's grants propagate."""
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    code = _package()
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="hop.handler",
                Code={"ZipFile": code}, Timeout=30, MemorySize=256,
                Environment={"Variables": {"TRACE_URL": trace_url}},
                Tags={"sim2real": CHECK},
                **({"DeadLetterConfig": {"TargetArn": dead_letter}} if dead_letter else {}),
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException" or attempt == 9
                    or not ("cannot be assumed" in err["Message"] or "SendMessage" in err["Message"])):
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


def _no_retries(lam, name: str) -> None:
    """Asynchronous retries off, so each event is attempted once."""
    put = lam.put_function_event_invoke_config(FunctionName=name, MaximumRetryAttempts=0)
    assert put.get("MaximumRetryAttempts") == 0, f"retries on {name} read {put!r}"


def _set_loop(lam, name: str, value: str) -> None:
    lam.put_function_recursion_config(FunctionName=name, RecursiveLoop=value)
    read = lam.get_function_recursion_config(FunctionName=name).get("RecursiveLoop")
    assert read == value, f"GetFunctionRecursionConfig on {name} read {read!r}, set {value!r}"


def _await_forward_grant(lam, name: str) -> None:
    """Invoke ``name`` synchronously with a one-hop chain until neither its forward nor its trace
    send is refused for access, the answer while the role's new grants propagate."""
    for attempt in range(10):
        got = lam.invoke(FunctionName=name, Payload=json.dumps(
            {"depth": 1, "ceiling": 2, "run": str(uuid.uuid4())}).encode())
        note = json.loads(got["Payload"].read())
        if "FunctionError" in got:
            denied = "AccessDenied" in str(note.get("errorMessage", ""))
        else:
            denied = (note.get("refused") or [None])[0] == "AccessDeniedException"
            if "refused" not in note:
                return
        if not denied or attempt == 9:
            raise AssertionError(f"the one-hop probe of {name} answered {note!r}")
        time.sleep(min(2 ** (attempt + 1), 15))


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
    """A function forwarding its own event asynchronously is stopped after about the documented 16
    invocations and the stopped event lands in its dead-letter queue, while an Allow twin forwards
    to its ceiling.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    guarded = ctx.unique_name("sim2real-xsvc-rdg-")
    twin = ctx.unique_name("sim2real-xsvc-rdt-")
    role = ctx.unique_name("sim2real-xsvc-rdr-")

    trace_url, trace_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-rdt-trace-"))
    dlq_url, dlq_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-rdt-dlq-"))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    fns = [f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{n}" for n in (guarded, twin)]
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fns},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": [trace_arn, dlq_arn]}]}
    iam.put_role_policy(RoleName=role, PolicyName="forward-and-report",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="forward-and-report"),
        "NoSuchEntity"))

    guarded_arn = _function(ctx, lam, logs, guarded, role_arn, trace_url, dlq_arn)
    twin_arn = _function(ctx, lam, logs, twin, role_arn, trace_url, None)
    assert [guarded_arn, twin_arn] == fns, f"function ARNs {[guarded_arn, twin_arn]!r} != {fns!r}"
    dead = lam.get_function_configuration(FunctionName=guarded).get("DeadLetterConfig")
    assert dead == {"TargetArn": dlq_arn}, f"the guarded function's DeadLetterConfig reads {dead!r}"
    _no_retries(lam, guarded)
    _no_retries(lam, twin)
    _set_loop(lam, guarded, "Terminate")
    _set_loop(lam, twin, "Allow")

    # The Allow twin proves the forwarding works end to end and that its ceiling is reachable; it
    # runs once, after a one-hop probe shows the role's fresh invoke grant is in effect.
    _await_forward_grant(lam, twin)
    want = set(range(1, _CEILING + 1))
    twin_run = str(uuid.uuid4())
    lam.invoke(FunctionName=twin, InvocationType="Event",
               Payload=json.dumps({"depth": 1, "ceiling": _CEILING, "run": twin_run}).encode())
    seen = _collect(ctx, sqs, trace_url, lambda m: m.get("run") == twin_run,
                    lambda kept: {m["depth"] for m in kept} >= want
                    or any("refused" in m for m in kept), 120,
                    f"every depth 1..{_CEILING} of the Allow twin")
    refused = [m for m in seen if "refused" in m]
    assert refused == [], f"the Allow twin's forwarding was refused: {refused!r}"
    assert {m["depth"] for m in seen} >= want, (
        f"the Allow twin reached only depths {sorted({m['depth'] for m in seen})!r}")

    run_id = str(uuid.uuid4())
    started = lam.invoke(FunctionName=guarded, InvocationType="Event",
                         Payload=json.dumps({"depth": 1, "ceiling": _CEILING, "run": run_id}).encode())
    assert started["StatusCode"] == 202, f"the first async invoke answered {started['StatusCode']!r}"
    letters = _collect(ctx, sqs, dlq_url, lambda m: m.get("run") == run_id, bool, 300,
                       "the stopped event in the dead-letter queue")
    letter = dict(letters[0])
    attrs = letter.pop("_attrs")
    stopped_at = letter.get("depth")
    assert isinstance(stopped_at, int) and 15 <= stopped_at <= 19, (
        f"the dead-lettered event carried depth {stopped_at!r}, not the one after about the "
        f"documented 16 invocations (15..19): "
        f"{letter!r}")
    assert letter == {"depth": stopped_at, "ceiling": _CEILING, "run": run_id}, (
        f"the dead-letter message body is not the stopped event: {letter!r}")
    request_id = attrs.pop("RequestID", None)
    assert isinstance(request_id, str) and re.fullmatch(r"[0-9a-f-]{36}", request_id), (
        f"the dead-letter RequestID attribute is not a request id: {request_id!r}")
    # The dead letter carries the status and message the synchronous refusal answers with.
    assert attrs == {"ErrorCode": "400",
                     "ErrorMessage": "The invocation request exceeded maximum recursion depth."}, (
        f"the dead-letter message attributes are {attrs!r}")

    hops = _collect(ctx, sqs, trace_url, lambda m: m.get("run") == run_id,
                    lambda kept: {m["depth"] for m in kept} >= set(range(1, stopped_at)), 120,
                    f"every depth below the stopped one ({stopped_at})")
    depths = {m["depth"] for m in hops}
    assert depths == set(range(1, stopped_at)), (
        f"the guarded chain ran depths {sorted(depths)!r}; the stopped event at depth "
        f"{stopped_at} must never have run")
    assert all("refused" not in m for m in hops), (
        f"an asynchronous forward was refused at the call instead of being dropped: {hops!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
