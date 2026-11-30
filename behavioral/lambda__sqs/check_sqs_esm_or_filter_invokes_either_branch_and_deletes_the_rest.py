"""sqs-esm-or-filter-invokes-either-branch-and-deletes-the-rest."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-or-filter-invokes-either-branch-and-deletes-the-rest"
GROUP = "event-filtering"
SERVICES = ["lambda", "sqs"]


def _body(label: str, **fields) -> str:
    return json.dumps({"label": label, **fields})


# Each body sent to the source queue, and whether one branch of the $or pattern matches it.
_BODIES = [
    ("gold-small", _body("gold-small", tier="gold", amount=5), True),
    ("silver-large", _body("silver-large", tier="silver", amount=150), True),
    ("gold-large", _body("gold-large", tier="gold", amount=500), True),
    ("silver-at-bound", _body("silver-at-bound", tier="silver", amount=100), False),
    ("silver-past-bound", _body("silver-past-bound", tier="silver", amount=101), True),
    ("capital-gold", _body("capital-gold", tier="Gold", amount=1), False),
    ("amount-as-text", _body("amount-as-text", tier="bronze", amount="150"), False),
    ("neither-field", _body("neither-field", kind="gold"), False),
]
_FIRST = _body("first", tier="gold")
_LAST = _body("last", tier="gold")

_PATTERN = {"body": {"$or": [{"tier": ["gold"]}, {"amount": [{"numeric": [">", 100]}]}]}}

_HANDLER = """
import os
import boto3

relay = boto3.client("sqs")


def handler(event, context):
    for rec in event["Records"]:
        relay.send_message(QueueUrl=os.environ["RELAY"], MessageBody=rec["body"])
    return {"records": len(event["Records"])}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _until(ctx, read, ok, label: str, limit_s: float = 120.0, step_s: float = 2.0):
    """Read until ``ok(value)``, bounded by ``limit_s`` and the time the runner leaves."""
    left = ctx.time_left()
    budget = min(limit_s, left - 20) if left is not None else limit_s
    end = time.monotonic() + max(budget, 5.0)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"gave up waiting for {label}; last read {value!r}")
        time.sleep(step_s)


def _queue(ctx, sqs, prefix: str) -> dict:
    name = ctx.unique_name(prefix)
    url = sqs.create_queue(QueueName=name, Attributes={"VisibilityTimeout": "60"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    return {"url": url, "arn": arn}


def _function_role(ctx, iam, source: dict, relay: dict) -> str:
    """A role that consumes the source queue and sends to the relay queue, with no logs: grant."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source["arn"],
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                    "sqs:ChangeMessageVisibility"]},
        {"Effect": "Allow", "Resource": relay["arn"], "Action": "sqs:SendMessage"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="queue-consumer", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-consumer"), "NoSuchEntity"))
    return arn


def _code() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", _HANDLER)
    return out.getvalue()


def _create_function(ctx, lam, logs, role_arn: str, relay: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="main.handler", Role=role_arn,
                Code={"ZipFile": _code()}, Timeout=30, MemorySize=128,
                Environment={"Variables": {"RELAY": relay["url"]}}, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A fresh role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _remove_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so the function and role outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def state():
        try:
            return lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _until(ctx, state, lambda s: s is None, f"mapping {uuid} to be deleted", limit_s=90)


def _create_mapping(ctx, lam, fn: str, queue_arn: str) -> str:
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                FunctionName=fn, EventSourceArn=queue_arn, BatchSize=10,
                FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
            )["UUID"]
            break
        except ClientError as exc:
            # The queue permissions of a fresh role reach Lambda only after IAM propagation.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _remove_mapping(ctx, lam, uuid))
    _until(ctx, lambda: lam.get_event_source_mapping(UUID=uuid)["State"],
           lambda s: s == "Enabled", f"mapping {uuid} to be Enabled")
    return uuid


def _drain(sqs, relay: dict, into: list) -> list:
    """Move whatever the relay queue holds now into ``into``, deleting each body read."""
    page = sqs.receive_message(QueueUrl=relay["url"], MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in page.get("Messages", []):
        into.append(msg["Body"])
        sqs.delete_message(QueueUrl=relay["url"], ReceiptHandle=msg["ReceiptHandle"])
    return into


def _labels(bodies: list) -> set:
    return {json.loads(b)["label"] for b in bodies}


def _backlog(sqs, source: dict) -> dict:
    attrs = sqs.get_queue_attributes(QueueUrl=source["url"], AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
        "ApproximateNumberOfMessagesDelayed"])["Attributes"]
    return {k: int(v) for k, v in attrs.items()}


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue mapping filtered on an $or of two body fields invokes for a message that either branch
    matches, or both, and deletes the rest from the queue uninvoked; amount 100 fails "> 100" and
    101 passes it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs-filtering.html
    """
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    source = _queue(ctx, sqs, "sim2real-xsvc-src-")
    relay = _queue(ctx, sqs, "sim2real-xsvc-relay-")
    role_arn = _function_role(ctx, ctx.client("iam"), source, relay)
    fn = _create_function(ctx, lam, ctx.client("logs"), role_arn, relay)
    uuid = _create_mapping(ctx, lam, fn, source["arn"])

    got: list = []
    # A first matching message brings the mapping's poller up before the graded ones are sent.
    sqs.send_message(QueueUrl=source["url"], MessageBody=_FIRST)
    _until(ctx, lambda: _drain(sqs, relay, got), lambda b: "first" in _labels(b),
           "the first matching message to reach the function", limit_s=180, step_s=1)

    for _, body, _ in _BODIES:
        sqs.send_message(QueueUrl=source["url"], MessageBody=body)
    sent_last = time.monotonic()
    sqs.send_message(QueueUrl=source["url"], MessageBody=_LAST)
    _until(ctx, lambda: _drain(sqs, relay, got), lambda b: "last" in _labels(b),
           "the last matching message to reach the function", limit_s=120, step_s=1)
    latency = time.monotonic() - sent_last

    # Unmatched messages are deleted by the mapping, so the source queue drains to nothing.
    _until(ctx, lambda: _backlog(sqs, source), lambda a: not any(a.values()),
           "the unmatched messages to be deleted from the source queue", limit_s=120)
    # Hold the relay open after the queue drained so a late unmatched message is seen and quoted.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        _drain(sqs, relay, got)

    want = {label for label, _, keep in _BODIES if keep} | {"first", "last"}
    assert _labels(got) == want, (
        f"the function received {sorted(_labels(got))!r}; the $or pattern allows {sorted(want)!r}"
    )
    left = sqs.receive_message(QueueUrl=source["url"], MaxNumberOfMessages=10, WaitTimeSeconds=1)
    assert left.get("Messages", []) == [], (
        f"the source queue still hands out messages: {[m['Body'] for m in left['Messages']]!r}"
    )
    _remove_mapping(ctx, lam, uuid)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
