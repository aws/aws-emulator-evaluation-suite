"""sqs-esm-prefix-message-attribute-filter-ignores-the-body-and-case."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-prefix-message-attribute-filter-ignores-the-body-and-case"
GROUP = "event-filtering"
SERVICES = ["lambda", "sqs"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_CODE = """
import json

def handler(event, context):
    for record in event["Records"]:
        print("SEEN " + json.loads(record["body"])["label"])
"""
# The rule reads the region message attribute's stringValue; a body field of the same name is
# a different property.
_PATTERN = {"messageAttributes": {"region": {"stringValue": [{"prefix": "eu-"}]}}}
# label -> (region attribute or None for no attribute, region field written into the body)
_SENT = {
    "starts-with-prefix": ("eu-west-1", None),
    "equals-prefix": ("eu-", None),
    "upper-case-prefix": ("EU-west-1", None),
    "prefix-not-leading": ("xeu-central-1", None),
    "prefix-only-in-body": (None, "eu-west-1"),
}
_PASSING = {"starts-with-prefix", "equals-prefix"}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and swallows only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 40.0))


def _until(ctx, read, done, seconds: float, what: str):
    """Poll ``read()`` until ``done(value)``; fail naming ``what`` and the last value."""
    deadline = time.monotonic() + _cap(ctx, seconds)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read {value!r}")
        time.sleep(2)


def _lag_tolerant(call):
    """Repeat ``call`` while a new role is still invisible to Lambda; ten tries at most."""
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 12.0)
    raise AssertionError("role never became usable")


def _drop_log_group(ctx, logs, group: str) -> None:
    """Delete ``group`` until three reads in a row find it gone; a late flush can recreate it."""
    deadline = time.monotonic() + _cap(ctx, 40.0)
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group!r} kept coming back")
            time.sleep(2)


def _mapping_gone(ctx, lam, uuid: str, seconds: float) -> None:
    """Delete the mapping and wait for its read to answer not-found."""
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

    _until(ctx, state, lambda s: s is None, seconds, "the deleted mapping is still readable")


def _seen(logs, group: str) -> set[str]:
    labels: set[str] = set()
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern='"SEEN"'):
            for event in page["events"]:
                labels.add(event["message"].split("SEEN ", 1)[1].strip())
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return labels


def _depth(sqs, url: str) -> tuple[int, int]:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"]), int(attrs["ApproximateNumberOfMessagesNotVisible"])


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A prefix rule on an SQS message attribute invokes the function only for values that begin with
    it, case-exact, never for a body field of that name; Lambda deletes the filtered-out messages.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    queue = ctx.unique_name("sim2real-pfma-q-")
    url = sqs.create_queue(QueueName=queue, Attributes={"VisibilityTimeout": "60"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    fn = ctx.unique_name("sim2real-pfma-fn-")
    group = f"/aws/lambda/{fn}"
    role = ctx.unique_name("sim2real-pfma-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="consume-own-queue", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": queue_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                        "sqs:ChangeMessageVisibility"]},
            {"Effect": "Allow",
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="consume-own-queue"),
        "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _CODE)
    ctx.on_cleanup(lambda: _drop_log_group(ctx, logs, group))
    _lag_tolerant(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
           lambda s: s == "Active", 120.0, "the function never became Active")

    mapping = _lag_tolerant(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=queue_arn, BatchSize=10,
        FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
        Tags={"sim2real": CHECK}))
    uuid = mapping["UUID"]
    ctx.on_cleanup(lambda: _mapping_gone(ctx, lam, uuid, 45.0))
    _until(ctx, lambda: lam.get_event_source_mapping(UUID=uuid)["State"],
           lambda s: s == "Enabled", 180.0, "the mapping never became Enabled")

    for label, (attribute, in_body) in _SENT.items():
        body = {"label": label} if in_body is None else {"label": label, "region": in_body}
        attributes = {} if attribute is None else {
            "region": {"DataType": "String", "StringValue": attribute}}
        sqs.send_message(QueueUrl=url, MessageBody=json.dumps(body), MessageAttributes=attributes)

    started = time.monotonic()
    seen = _until(ctx, lambda: _seen(logs, group), lambda s: _PASSING <= s, 240.0,
                  "the messages whose region attribute starts with 'eu-' never reached the function")
    latency = time.monotonic() - started
    # Hold the other messages' absence for three times the passing ones' latency.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        time.sleep(2)
        seen |= _seen(logs, group)
    assert seen == _PASSING, (
        f"the function saw {sorted(seen)!r}; prefix 'eu-' on the attribute passes only "
        f"{sorted(_PASSING)!r}")

    # A filtered-out message is deleted by Lambda, so nothing stays visible or in flight.
    depth = _until(ctx, lambda: _depth(sqs, url), lambda d: d == (0, 0), 120.0,
                   "the filtered-out messages were not removed from the queue")
    assert depth == (0, 0), f"queue (visible, in flight) is {depth!r}"

    # Deleted here so the cleanup chain is left only fast deletes.
    _mapping_gone(ctx, lam, uuid, 150.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
