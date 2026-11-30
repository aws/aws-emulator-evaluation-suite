"""dead-letter-queue-added-by-configuration-update-gets-the-event-once-its-retry-also-errors."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-letter-queue-added-by-configuration-update-gets-the-event-once-its-retry-also-errors"
GROUP = "async-error-handling"
SERVICES = ["lambda", "sqs"]

# The handler notes each attempt on its own side queue, then always raises.
_HANDLER = """
import json, os
import boto3

_sqs = boto3.client("sqs")

def handler(event, context):
    _sqs.send_message(
        QueueUrl=os.environ["ATTEMPTS_URL"],
        MessageBody=json.dumps({"tag": event.get("tag"), "rid": context.aws_request_id}),
    )
    raise RuntimeError("handler refused " + str(event.get("tag")))
"""

_DELIVERY_WAIT_S = 420.0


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _wait_cap(ctx, cap_s: float) -> float:
    """``cap_s``, cut to the runner's remaining time less a margin so the wait fails by itself."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _queue(ctx, sqs, label: str) -> dict:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}


def _role(ctx, queue_arns: list[str]) -> str:
    """An execution role that may only send to ``queue_arns``; it writes no logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-dlqrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="send-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-only"), "NoSuchEntity"))
    return arn


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _while_role_settles(call):
    """Run ``call``, retrying a bounded number of times while Lambda cannot yet use the new role."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "InvalidParameterValueException" and (
                "cannot be assumed" in err.get("Message", "")
                or "does not have permissions" in err.get("Message", ""))
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _settled(lam, name: str) -> dict:
    """Poll until the function is Active and its last update finished."""
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        assert cfg.get("State") != "Failed" and cfg.get("LastUpdateStatus") != "Failed", (
            f"function {name} failed: {cfg.get('StateReason')!r} {cfg.get('LastUpdateStatusReason')!r}")
        assert time.monotonic() < deadline, f"function {name} never settled: {cfg.get('State')!r}"
        time.sleep(2)


def _receive_all(sqs, url: str) -> list[dict]:
    """One short receive of everything visible, deleting what it returns."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                              MessageAttributeNames=["All"]).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A dead-letter queue added to a live function by UpdateFunctionConfiguration receives an async
    event only after the retry also failed: the body is the event, RequestID is the id every attempt
    ran under, ErrorCode is 200 and ErrorMessage is the handler's error.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    attempts = _queue(ctx, sqs, "tries")
    dlq = _queue(ctx, sqs, "dlq")
    role_arn = _role(ctx, [attempts["arn"], dlq["arn"]])

    fn = ctx.unique_name("sim2real-xsvc-dlqfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _while_role_settles(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=15, MemorySize=128,
        Environment={"Variables": {"ATTEMPTS_URL": attempts["url"]}},
        Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    created = _settled(lam, fn)
    assert "TargetArn" not in created.get("DeadLetterConfig", {}), (
        f"a function created without a dead-letter queue reports {created.get('DeadLetterConfig')!r}")

    lam.put_function_event_invoke_config(FunctionName=fn, MaximumRetryAttempts=1)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=fn),
                             "ResourceNotFoundException"))

    _while_role_settles(lambda: lam.update_function_configuration(
        FunctionName=fn, DeadLetterConfig={"TargetArn": dlq["arn"]}))
    updated = _settled(lam, fn)
    assert updated.get("DeadLetterConfig", {}).get("TargetArn") == dlq["arn"], (
        f"after the update the function reports DeadLetterConfig {updated.get('DeadLetterConfig')!r}")

    tag = ctx.unique_name("evt-")
    event = {"tag": tag, "items": [3, 1, 4]}
    resp = lam.invoke(FunctionName=fn, InvocationType="Event", Payload=json.dumps(event).encode())
    assert resp["StatusCode"] == 202, f"an Event invoke answered {resp['StatusCode']!r}, not 202"
    request_id = resp["ResponseMetadata"]["RequestId"]

    dead: list[dict] = []
    tries: list[dict] = []
    deadline = time.monotonic() + _wait_cap(ctx, _DELIVERY_WAIT_S)
    while not dead:
        tries += [json.loads(m["Body"]) for m in _receive_all(sqs, attempts["url"])]
        dead += _receive_all(sqs, dlq["url"])
        assert time.monotonic() < deadline, (
            f"no dead-letter message within {_DELIVERY_WAIT_S}s; attempts seen {tries!r}")

    # An attempt's note is stored before it raises, so every attempt that preceded the dead-letter
    # message is already on the side queue: drain it to the first empty read, waiting for no count.
    for _ in range(5):
        batch = [json.loads(m["Body"]) for m in _receive_all(sqs, attempts["url"])]
        if not batch:
            break
        tries += batch
    assert len(tries) >= 2, (
        f"when the dead-letter message was read {len(tries)} attempt(s) had run; with "
        f"MaximumRetryAttempts=1 both must run before the event is dead-lettered: {tries!r}")
    assert {t["tag"] for t in tries} == {tag}, f"attempts carried other events: {tries!r}"
    assert {t["rid"] for t in tries} == {request_id}, (
        f"every attempt of one async event runs under its invoke's request id; attempts ran "
        f"under {sorted({t['rid'] for t in tries})!r}")

    assert len(dead) == 1, f"one failed event produced {len(dead)} dead-letter messages"
    msg = dead[0]
    assert json.loads(msg["Body"]) == event, (
        f"the dead-letter body is not the event as sent: {msg['Body'][:300]!r}")
    attrs = msg.get("MessageAttributes", {})
    assert sorted(attrs) == ["ErrorCode", "ErrorMessage", "RequestID"], (
        f"dead-letter message attributes were {sorted(attrs)!r}")
    assert attrs["RequestID"] == {"StringValue": request_id, "DataType": "String"}, (
        f"RequestID attribute {attrs['RequestID']!r} does not name the invoke's request id")
    assert attrs["ErrorCode"] == {"StringValue": "200", "DataType": "Number"}, (
        f"ErrorCode attribute was {attrs['ErrorCode']!r}, expected Number 200")
    assert attrs["ErrorMessage"] == {"StringValue": f"handler refused {tag}", "DataType": "String"}, (
        f"ErrorMessage attribute was {attrs['ErrorMessage']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
