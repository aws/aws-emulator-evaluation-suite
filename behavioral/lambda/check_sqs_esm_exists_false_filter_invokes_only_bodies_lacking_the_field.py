"""sqs-esm-exists-false-filter-invokes-only-bodies-lacking-the-field."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-exists-false-filter-invokes-only-bodies-lacking-the-field"
GROUP = "event-filtering"
SERVICES = ["lambda"]

# Label -> (message body, whether an {"exists": false} rule on top-level "owner" matches it).
# A plain-text body has no fields at all, so the rule matches it as well.
_CASES = {
    "owner-absent": ({"state": "open"}, True),
    "owner-only-nested": ({"team": {"owner": "kim"}}, True),
    "owner-text": ({"owner": "kim"}, False),
    "owner-empty-text": ({"owner": ""}, False),
    "owner-number": ({"owner": 7}, False),
    "owner-false": ({"owner": False}, False),
}
_PLAIN_TEXT = "plain text with no fields"
_RULE = {"body": {"owner": [{"exists": False}]}}

_RELAY_CODE = """
import os
import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    for record in event["Records"]:
        _sqs.send_message(QueueUrl=os.environ["SEEN_QUEUE"], MessageBody=record["body"])
    return len(event["Records"])
"""


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` so only the resource's own not-found codes are swallowed."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete the function's log group until three reads in a row find it gone."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _poll(ctx, read, done, what: str, cap_s: float = 120.0, pause_s: float = 2.0):
    """Call ``read`` until ``done`` accepts its value, within ``cap_s`` and the runner's budget."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    stop = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {what}; last value {value!r}")
        time.sleep(pause_s)


def _new_queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix),
                           Attributes={"VisibilityTimeout": "45"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _role(ctx, iam, source_arn: str, seen_arn: str) -> str:
    """An execution role allowed to consume the source queue and write to the seen queue."""
    name = ctx.unique_name("sim2real-esmabsent-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                    "sqs:ChangeMessageVisibility"]},
        {"Effect": "Allow", "Resource": seen_arn, "Action": "sqs:SendMessage"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="relay", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="relay"),
                             "NoSuchEntity"))
    return arn


def _while_iam_settles(call):
    """Retry ``call`` while a fresh role is not yet usable by Lambda; ten tries at most."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    raise AssertionError("unreachable")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("relay.py", _RELAY_CODE)
    return buf.getvalue()


def _drop_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping and wait for it to vanish, so the role and queues outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def gone() -> bool:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, "the mapping to be deleted", cap_s=90)


def _collect(sqs, url: str, labels: list) -> list:
    """Append the label of each message the seen queue holds now, deleting what was read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for m in got.get("Messages", []):
        body = m["Body"]
        # A plain-text body that reached the function is recorded as itself.
        labels.append(json.loads(body)["label"] if body.startswith("{") else body)
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return labels


def _source_depth(sqs, url: str) -> int:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
        "ApproximateNumberOfMessagesDelayed"])["Attributes"]
    return sum(int(v) for v in attrs.values())


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An SQS mapping filter {"exists": false} on a body field invokes the function for bodies
    without that top-level field (a nested namesake or a plain-text body included); a present
    value, even empty or false, does not match, and Lambda deletes those messages uninvoked.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs-filtering.html
    """
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    source_url, source_arn = _new_queue(ctx, sqs, "sim2real-esmabsent-src-")
    seen_url, seen_arn = _new_queue(ctx, sqs, "sim2real-esmabsent-seen-")
    role_arn = _role(ctx, ctx.client("iam"), source_arn, seen_arn)

    fn = ctx.unique_name("sim2real-esmabsent-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _while_iam_settles(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="relay.handler", Role=role_arn,
        Code={"ZipFile": _zip()}, Timeout=20, MemorySize=128,
        Environment={"Variables": {"SEEN_QUEUE": seen_url}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    uuid = _while_iam_settles(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=source_arn, BatchSize=10,
        FilterCriteria={"Filters": [{"Pattern": json.dumps(_RULE)}]}))["UUID"]
    ctx.on_cleanup(lambda: _drop_mapping(ctx, lam, uuid))
    _poll(ctx, lambda: lam.get_event_source_mapping(UUID=uuid)["State"],
          lambda s: s == "Enabled", "the mapping to reach Enabled")

    labels: list = []
    # A matching message first, so the poller is running before the graded bodies arrive.
    sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"label": "opener"}))
    _poll(ctx, lambda: _collect(sqs, seen_url, labels), lambda got: "opener" in got,
          "the opening message to reach the function", cap_s=180, pause_s=1)

    for label, (fields, _) in _CASES.items():
        sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"label": label, **fields}))
    sqs.send_message(QueueUrl=source_url, MessageBody=_PLAIN_TEXT)
    sent = time.monotonic()
    sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"label": "closer"}))
    _poll(ctx, lambda: _collect(sqs, seen_url, labels), lambda got: "closer" in got,
          "the closing message to reach the function", cap_s=120, pause_s=1)
    latency = time.monotonic() - sent

    _poll(ctx, lambda: _source_depth(sqs, source_url), lambda n: n == 0,
          "Lambda to delete every message from the source queue")
    # Keep reading the seen queue after the source emptied, so a late wrong delivery is caught.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        _collect(sqs, seen_url, labels)

    # Standard queues deliver at least once, so the invoked labels are compared as a set.
    expected = {"opener", "closer", _PLAIN_TEXT} | {k for k, (_, hit) in _CASES.items() if hit}
    assert set(labels) == expected, (
        f"the function was invoked for {sorted(set(labels))!r}; an exists-false rule matches only "
        f"{sorted(expected)!r}"
    )
    leftover = sqs.receive_message(QueueUrl=source_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    assert leftover.get("Messages", []) == [], (
        f"unmatched messages are still in the source queue: "
        f"{[m['Body'] for m in leftover.get('Messages', [])]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
