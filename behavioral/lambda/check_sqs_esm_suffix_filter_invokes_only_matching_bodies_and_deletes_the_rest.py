"""sqs-esm-suffix-filter-invokes-only-matching-bodies-and-deletes-the-rest."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-suffix-filter-invokes-only-matching-bodies-and-deletes-the-rest"
GROUP = "event-filtering"
SERVICES = ["lambda", "sqs"]

_DELIVERY_BUDGET_S = 420.0
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole",
)
_HANDLER = """
import json

def handler(event, context):
    for rec in event["Records"]:
        doc = json.loads(rec["body"])
        print("DELIVERED " + json.dumps({"id": doc["id"]}))
    return {}
"""
# A body is matched on its decoded JSON; suffix matching is exact and case-sensitive.
_PATTERN = {"body": {"file": [{"suffix": ".png"}]}}
_MESSAGES = (
    {"id": "trailing-text", "file": "scan.png.txt"},
    {"id": "upper-case", "file": "scan.PNG"},
    {"id": "match", "file": "scan.png"},
)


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


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _reap_log_group(ctx, logs, name: str, reads: int = 3) -> None:
    """Delete the function's log group until several reads in a row find it absent."""
    deadline = time.monotonic() + _budget(ctx, 180.0)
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
                raise AssertionError(f"log group {name!r} kept reappearing; {absent} clean reads")
            time.sleep(2)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-esmsfx-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _retry_on_role_lag(call):
    """Run ``call`` while a freshly made role has not yet propagated; at most 10 attempts."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _wait_function_active(ctx, lam, name: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"function never became Active; last state {state!r}")
        time.sleep(2)


def _wait_mapping_enabled(ctx, lam, uuid: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"event source mapping never became Enabled; last {state!r}")
        time.sleep(2)


def _delete_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so its queue and role outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _budget(ctx, 240.0)
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("event source mapping still present after its delete")
        time.sleep(2)


def _delivered(logs, group: str) -> list[str]:
    """Every id the handler logged as delivered, in log order."""
    ids: list[str] = []
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern='"DELIVERED"')
        for page in pages:
            for event in page["events"]:
                line = event["message"].split("DELIVERED ", 1)[1]
                ids.append(json.loads(line)["id"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return ids


def _queue_depth(sqs, url: str) -> tuple[str, str]:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
      "depends:aws-managed-policy:AWSLambdaSQSQueueExecutionRole")
def run(ctx) -> None:
    """A suffix filter on an SQS mapping invokes the function only for a body ending exactly in the
    suffix (case-sensitive, at the very end), and Lambda deletes the filtered-out messages.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _make_role(ctx, iam)

    queue = ctx.unique_name("sim2real-esmsfx-q-")
    url = sqs.create_queue(QueueName=queue, Attributes={"VisibilityTimeout": "60"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    fn = ctx.unique_name("sim2real-esmsfx-fn-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, logs, group))
    _retry_on_role_lag(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK},
    ))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _wait_function_active(ctx, lam, fn)

    for msg in _MESSAGES:
        sqs.send_message(QueueUrl=url, MessageBody=json.dumps(msg))

    mapping = _retry_on_role_lag(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=queue_arn, BatchSize=10,
        FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
    ))
    uuid = mapping["UUID"]
    ctx.on_cleanup(lambda: _delete_mapping(ctx, lam, uuid))
    stored = json.loads(mapping["FilterCriteria"]["Filters"][0]["Pattern"])
    assert stored == _PATTERN, f"the mapping stored pattern {stored!r}, expected {_PATTERN!r}"
    _wait_mapping_enabled(ctx, lam, uuid)

    start = time.monotonic()
    deadline = start + _budget(ctx, _DELIVERY_BUDGET_S)
    # Log reads are not monotonic, so every read is added to what was already seen.
    seen = set(_delivered(logs, group))
    while "match" not in seen:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the message whose file ends in '.png' never arrived; saw {sorted(seen)!r}")
        time.sleep(2)
        seen |= set(_delivered(logs, group))
    latency = time.monotonic() - start

    # Hold the filtered-out messages' absence over three times the matching one's latency.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        time.sleep(2)
        seen |= set(_delivered(logs, group))
    assert seen == {"match"}, (
        f"the function saw {sorted(seen)!r}; only 'match' ends exactly in '.png'"
    )

    # Filtered-out messages are deleted by Lambda, so the queue drains to empty.
    deadline = time.monotonic() + _budget(ctx, 180.0)
    depth = _queue_depth(sqs, url)
    while depth != ("0", "0"):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"queue still holds (visible, in flight) = {depth!r} after filtering; expected 0, 0"
            )
        time.sleep(2)
        depth = _queue_depth(sqs, url)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
