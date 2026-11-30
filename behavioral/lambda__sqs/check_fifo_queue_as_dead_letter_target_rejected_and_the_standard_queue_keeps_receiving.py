"""fifo-queue-as-dead-letter-target-rejected-and-the-standard-queue-keeps-receiving."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-queue-as-dead-letter-target-rejected-and-the-standard-queue-keeps-receiving"
GROUP = "async-error-handling"
SERVICES = ["lambda", "sqs"]

_HANDLER = """
def handler(event, context):
    raise LookupError("no route for " + str(event.get("order")))
"""

_ARRIVAL_WAIT_S = 240.0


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


def _queue(ctx, sqs, label: str, *, fifo: bool = False) -> dict:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-") + (".fifo" if fifo else "")
    attributes = {"FifoQueue": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}


def _role(ctx, queue_arns: list[str]) -> str:
    """An execution role that may send to every queue in ``queue_arns``; it writes no logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-fiforole-")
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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself the finding and raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _bodies(sqs, url: str) -> list[dict]:
    """One short receive of everything visible, deleting what it returns."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FIFO queue is refused as a function's DeadLetterConfig target even when the role may send to
    it; the standard queue configured before stays in place and still receives the failed event.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    standard = _queue(ctx, sqs, "std")
    fifo = _queue(ctx, sqs, "fifo", fifo=True)
    role_arn = _role(ctx, [standard["arn"], fifo["arn"]])

    fn = ctx.unique_name("sim2real-xsvc-fifofn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _while_role_settles(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _settled(lam, fn)
    lam.put_function_event_invoke_config(FunctionName=fn, MaximumRetryAttempts=0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=fn),
                             "ResourceNotFoundException"))

    # Positive control: the standard queue, under the same grant, is accepted.
    _while_role_settles(lambda: lam.update_function_configuration(
        FunctionName=fn, DeadLetterConfig={"TargetArn": standard["arn"]}))
    _settled(lam, fn)

    code, message = _refusal(lambda: lam.update_function_configuration(
        FunctionName=fn, DeadLetterConfig={"TargetArn": fifo["arn"]}))
    assert (code, message) == (
        "InvalidParameterValueException",
        "Invalid dead letter queue ARN: FIFO SQS queue is not supported for dead letter configuration",
    ), (
        f"a FIFO dead-letter queue answered {code!r}: {message!r}")
    kept = _settled(lam, fn)
    assert kept.get("DeadLetterConfig", {}).get("TargetArn") == standard["arn"], (
        f"the refused update changed DeadLetterConfig to {kept.get('DeadLetterConfig')!r}")

    order = ctx.unique_name("order-")
    resp = lam.invoke(FunctionName=fn, InvocationType="Event",
                      Payload=json.dumps({"order": order}).encode())
    assert resp["StatusCode"] == 202, f"an Event invoke answered {resp['StatusCode']!r}"
    seen: list[dict] = []
    deadline = time.monotonic() + _wait_cap(ctx, _ARRIVAL_WAIT_S)
    while not seen:
        seen += _bodies(sqs, standard["url"])
        assert time.monotonic() < deadline, "the failed event never reached the standard queue"
    assert seen == [{"order": order}], f"the standard dead-letter queue received {seen!r}"
    on_fifo = _bodies(sqs, fifo["url"])
    assert on_fifo == [], f"the refused FIFO queue received {on_fifo!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
