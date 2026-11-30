"""sqs-esm-numeric-range-filter-delivers-only-json-numbers-inside-the-bounds."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-numeric-range-filter-delivers-only-json-numbers-inside-the-bounds"
GROUP = "event-filtering"
SERVICES = ["lambda", "sqs"]

# The handler relays the "ref" of every record it is handed to a second queue of the check's own.
_RELAY_SOURCE = """
import json
import os

import boto3

_out = boto3.client("sqs")


def handler(event, context):
    for record in event["Records"]:
        ref = json.loads(record["body"])["ref"]
        _out.send_message(QueueUrl=os.environ["RELAY_QUEUE_URL"], MessageBody=ref)
    return {}
"""

# Lower bound exclusive, upper bound inclusive.
_RANGE_PATTERN = {"body": {"price": [{"numeric": [">", 10, "<=", 20]}]}}

# ref -> message body; the refs under _INSIDE are the only ones the range admits.
_BODIES = {
    "upper-edge": {"price": 20},
    "midpoint-fraction": {"price": 12.5},
    "just-over-lower": {"price": 10.25},
    "lower-edge": {"price": 10},
    "just-over-upper": {"price": 20.5},
    "number-as-string": {"price": "15"},
    "no-price": {"cost": 15},
}
_INSIDE = {"upper-edge", "midpoint-fraction", "just-over-lower"}

_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A numeric range filter on an SQS mapping invokes the function only for JSON numbers above the
    exclusive lower bound and up to the inclusive upper one; both edges' outside neighbours, a numeric
    string and a body without the field never reach it, and are still removed from the queue.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs-filtering.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")

    source = _make_queue(ctx, sqs, "src")
    relay = _make_queue(ctx, sqs, "relay")
    role_arn = _make_role(ctx, source, relay)

    fn = ctx.unique_name("sim2real-xsvc-numrange-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _make_function(ctx, lam, fn, role_arn, relay["url"])

    uuid = _make_mapping(ctx, lam, fn, source["arn"])
    stored = json.loads(lam.get_event_source_mapping(UUID=uuid)["FilterCriteria"]["Filters"][0][
        "Pattern"])
    assert stored == _RANGE_PATTERN, f"mapping stores pattern {stored!r}, sent {_RANGE_PATTERN!r}"

    sent = sqs.send_message_batch(QueueUrl=source["url"], Entries=[
        {"Id": ref, "MessageBody": json.dumps({"ref": ref, **body})}
        for ref, body in _BODIES.items()])
    assert not sent.get("Failed"), f"SendMessageBatch refused entries: {sent.get('Failed')!r}"
    assert len(sent["Successful"]) == len(_BODIES), f"batch accepted {sent['Successful']!r}"

    # Positive leg: every in-range ref reaches the function, timed for the absence window below.
    started = time.monotonic()
    relayed = _relay_until(sqs, relay["url"], lambda seen: _INSIDE <= seen, budget_s=240)
    latency_s = time.monotonic() - started

    # The mapping deletes a message only after it was filtered out or its invocation returned, so an
    # empty source queue means every relay the function would ever send was already sent.
    _poll(lambda: _depth(sqs, source["url"]), lambda d: d == ("0", "0"), budget_s=180,
          what="the source queue holds no visible or in-flight message", consecutive=3)
    relayed |= _relay_for(sqs, relay["url"], max(10.0, 3 * latency_s))

    leaked = sorted(relayed - _INSIDE)
    assert leaked == [], f"refs outside the numeric range reached the function: {leaked!r}"
    assert relayed == _INSIDE, f"function saw refs {sorted(relayed)!r}, expected {sorted(_INSIDE)!r}"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the listed not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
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


def _poll(read, ok, *, budget_s: float, what: str, consecutive: int = 1):
    """Read until ``ok`` holds on ``consecutive`` reads in a row; raise naming the last read."""
    deadline = time.monotonic() + budget_s
    streak = 0
    while True:
        last = read()
        streak = streak + 1 if ok(last) else 0
        if streak >= consecutive:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget_s}s for {what}; last read {last!r}")
        time.sleep(2)


def _make_queue(ctx, sqs, label: str) -> dict:
    """A tagged standard queue of the check's own, its delete registered."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    return {"url": url, "arn": arn}


def _make_role(ctx, source: dict, relay: dict) -> str:
    """An execution role that may consume ``source`` and send to ``relay``, and nothing else."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-numrange-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source["arn"],
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
        {"Effect": "Allow", "Resource": relay["arn"], "Action": "sqs:SendMessage"}]}
    iam.put_role_policy(RoleName=name, PolicyName="queue-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-access"), "NoSuchEntity"))
    return arn


def _make_function(ctx, lam, fn: str, role_arn: str, relay_url: str) -> None:
    """The relay function from an inline zip, created through the new role's propagation window."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _RELAY_SOURCE)
    params = {"FunctionName": fn, "Runtime": "python3.12", "Role": role_arn,
              "Handler": "relay.handler", "Code": {"ZipFile": buf.getvalue()}, "Timeout": 20,
              "Environment": {"Variables": {"RELAY_QUEUE_URL": relay_url}},
              "Tags": {"sim2real": CHECK}}
    for attempt in range(10):
        try:
            lam.create_function(**params)
            break
        except ClientError as exc:
            # A role IAM has just created may not yet be assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _poll(lambda: lam.get_function_configuration(FunctionName=fn)["State"],
          lambda s: s == "Active", budget_s=120, what=f"function {fn} is Active")


def _make_mapping(ctx, lam, fn: str, queue_arn: str) -> str:
    """The filtered mapping, created once the role's queue permissions are visible, polled Enabled."""
    criteria = {"Filters": [{"Pattern": json.dumps(_RANGE_PATTERN)}]}
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                FunctionName=fn, EventSourceArn=queue_arn, BatchSize=10,
                FilterCriteria=criteria)["UUID"]
            break
        except ClientError as exc:
            # The role's inline policy may not yet grant ReceiveMessage to the mapping's check.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_mapping(lam, uuid), "ResourceNotFoundException"))
    _poll(lambda: lam.get_event_source_mapping(UUID=uuid)["State"], lambda s: s == "Enabled",
          budget_s=120, what="the mapping is Enabled")
    return uuid


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so its poller never outlives the role."""
    lam.delete_event_source_mapping(UUID=uuid)
    deadline = time.monotonic() + 90
    while True:
        try:
            state = lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping still present in state {state!r} after 90s")
        time.sleep(2)


def _depth(sqs, url: str) -> tuple:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


def _take(sqs, url: str, wait_s: int) -> set:
    """Receive one batch from the relay queue, delete it, and return the refs it carried."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=wait_s).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return {m["Body"] for m in got}


def _relay_until(sqs, url: str, done, *, budget_s: float) -> set:
    """Refs relayed until ``done(refs)`` holds; raise with what arrived if it never does."""
    deadline = time.monotonic() + budget_s
    seen: set = set()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"in-range refs not all relayed within {budget_s}s; saw "
                                 f"{sorted(seen)!r}, want {sorted(_INSIDE)!r}")
        seen |= _take(sqs, url, 5)
    return seen


def _relay_for(sqs, url: str, window_s: float) -> set:
    """Every ref relayed over ``window_s`` seconds."""
    deadline = time.monotonic() + window_s
    seen: set = set()
    while time.monotonic() < deadline:
        seen |= _take(sqs, url, 5)
    return seen


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
