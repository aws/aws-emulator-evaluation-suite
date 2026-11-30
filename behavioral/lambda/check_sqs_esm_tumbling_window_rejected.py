"""sqs-esm-tumbling-window-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-tumbling-window-rejected"
GROUP = "event-source-mapping-source-support"
SERVICES = ["lambda"]

_CODE = "def handler(event, context):\n    return {'received': len(event.get('Records', []))}\n"


def _budget(ctx, cap: float) -> float:
    """How long one wait may run: the remaining budget minus room for teardown, never below 15 s."""
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 90.0))


def _teardown(undo, *not_found: str):
    """Cleanup for ``undo()``: the resource's own not-found codes are tolerated, all else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Remove ``name`` until three consecutive reads miss it; raise if it keeps coming back."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"{name} was recreated throughout {budget_s}s of deletes")
            time.sleep(2)


def _refused(call) -> tuple[str, str]:
    """The ``(code, message)`` of the refusal; an accepted call raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got an accepted call returning {answer!r}")


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _CODE)
    return raw.getvalue()


def _poll(ctx, read, ok, label: str):
    """Read until ``ok(value)``; raise with the last value once the bounded wait is spent."""
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} did not settle; last read {value!r}")
        time.sleep(2)


def _while_role_propagates(ctx, call, hint: str):
    """Repeat ``call`` while Lambda still refuses a new role's grant naming ``hint`` (bounded)."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or hint not in err.get("Message", ""):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _delete_mapping(lam, uuid: str) -> None:
    lam.delete_event_source_mapping(UUID=uuid)
    for _ in range(60):
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"mapping {uuid} still readable after its delete")


def _mappings(lam, fn: str) -> list[str]:
    uuids = []
    for page in lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn):
        uuids.extend(m["UUID"] for m in page["EventSourceMappings"])
    return uuids


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SQS event source mapping refuses a tumbling window, which only stream sources take,
    and creates nothing; the same mapping without the window is accepted.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-kinesis-windows.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateEventSourceMapping.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")

    queue = ctx.unique_name("sim2real-behav-sqtw-q-")
    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-behav-sqtw-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    consume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                   "sqs:ChangeMessageVisibility"],
        "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="queue-consumer", PolicyDocument=json.dumps(consume))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="queue-consumer"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-behav-sqtw-fn-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    _while_role_propagates(ctx, lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
        Code={"ZipFile": _package()}, Tags={"sim2real": CHECK},
    ), "cannot be assumed")
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException"))
    _poll(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
          lambda s: s in ("Active", "Failed"), f"function {fn}")

    accepted = _while_role_propagates(ctx, lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=queue_arn, Enabled=False, BatchSize=5,
    ), "permission")
    uuid = accepted["UUID"]
    ctx.on_cleanup(_teardown(lambda u=uuid: _delete_mapping(lam, u), "ResourceNotFoundException"))
    stored = _poll(ctx, lambda: lam.get_event_source_mapping(UUID=uuid),
                   lambda m: m["State"] == "Disabled", f"mapping {uuid}")
    assert stored["EventSourceArn"] == queue_arn and stored["BatchSize"] == 5, (
        f"the accepted mapping reads source/batch {stored.get('EventSourceArn')!r}/"
        f"{stored.get('BatchSize')!r}, expected the queue and 5")
    assert stored.get("TumblingWindowInSeconds") is None, (
        f"a mapping created without a window reads TumblingWindowInSeconds "
        f"{stored.get('TumblingWindowInSeconds')!r}, expected none")
    listed = _poll(ctx, lambda: _mappings(lam, fn), lambda u: uuid in u, f"listing for {fn}")
    assert listed == [uuid], f"the function's mapping listing reads {listed!r}, expected only the accepted one"
    _delete_mapping(lam, uuid)

    got = _refused(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=queue_arn, Enabled=False, BatchSize=5,
        TumblingWindowInSeconds=60,
    ))
    want = ("InvalidParameterValueException",
            "Unsupported TumblingWindowInSeconds parameter for given event source mapping type.")
    assert got == want, f"a 60-second window on a queue mapping was answered {got!r}, expected {want!r}"

    left = _mappings(lam, fn)
    assert left == [], f"the refused request left mapping(s) {left!r} on the function"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
